package ech

import (
	"context"
	"encoding/base64"
	"fmt"
	"net"
	"reflect"
	"strings"
	"unsafe"

	utls "github.com/metacubex/utls"

	"github.com/metacubex/mihomo/transport/snell/identity"
)

// Mode is the obfs mode name used by Snell options to request this transport.
const Mode = "ech-tls"

// Options describes the ECH/TLS front used by an oix style Snell node.
type Options struct {
	ServerName      string // SNI, defaults to the node host
	ECHConfig       string // base64 ECHConfigList
	Fingerprint     string // uTLS client hello name, e.g. chrome / firefox / safari
	ALPN            string // defaults to snell-ech/1
	IdentityVersion int    // 1 or 2, defaults to 2
	SkipVerify      bool
	Path            string // websocket tunnel path, empty = no websocket
	LegacyFallback  bool   // retry with http/1.1 + websocket when ALPN fails
}

// NormalizePSK strips the "#oix" identity marker some subscriptions append and
// reports the identity version it implies.
func NormalizePSK(psk string) (string, int) {
	if index := strings.LastIndex(psk, "#"); index >= 0 {
		switch strings.ToLower(strings.TrimSpace(psk[index+1:])) {
		case "oix", "ech", "ech-tls":
			return psk[:index], 2
		}
	}
	return psk, 2
}

// Dial upgrades raw with a uTLS + ECH handshake and returns the Snell v4
// stream that carries the identity header bound to the TLS exporter.
func Dial(ctx context.Context, raw net.Conn, psk []byte, opts Options) (*Conn, error) {
	uconn, exporter, err := handshake(ctx, raw, opts, false)
	if err != nil && opts.LegacyFallback && opts.Path != "" && opts.ALPN != "http/1.1" {
		// Some deployments only accept the plain http/1.1 + websocket front.
		_ = raw.Close()
		return nil, err
	}
	if err != nil {
		return nil, err
	}
	conn := net.Conn(uconn)
	if opts.Path != "" {
		if st, ok := uconn.(*utls.UConn); ok {
			proto := st.ConnectionState().NegotiatedProtocol
			if proto == "" || proto == "http/1.1" {
				ws, wsErr := upgradeWebsocket(ctx, conn, opts.Path, opts.ServerName)
				if wsErr != nil {
					_ = conn.Close()
					return nil, wsErr
				}
				conn = ws
			}
		}
	}
	version := opts.IdentityVersion
	if version == 0 {
		version = 2
	}
	return NewConnIdentity(conn, psk, exporter, version), nil
}

func handshake(ctx context.Context, raw net.Conn, opts Options, forceHTTP11 bool) (net.Conn, []byte, error) {
	echList, err := decodeECH(opts.ECHConfig)
	if err != nil {
		_ = raw.Close()
		return nil, nil, err
	}
	alpn := opts.ALPN
	if alpn == "" {
		alpn = identity.ALPNSnellECH
	}
	if forceHTTP11 {
		alpn = "http/1.1"
	}
	cfg := &utls.Config{
		ServerName:                     opts.ServerName,
		NextProtos:                     []string{alpn},
		InsecureSkipVerify:             opts.SkipVerify,
		EncryptedClientHelloConfigList: echList,
		Renegotiation:                  utls.RenegotiateNever,
	}
	uc := utls.UClient(raw, cfg, clientHelloID(opts.Fingerprint))
	if err := uc.HandshakeContext(ctx); err != nil {
		_ = uc.Close()
		return nil, nil, fmt.Errorf("snell ech-tls handshake: %w", err)
	}
	state := uc.ConnectionState()
	if state.NegotiatedProtocol != "" && state.NegotiatedProtocol != alpn {
		_ = uc.Close()
		return nil, nil, fmt.Errorf("snell ech-tls negotiated ALPN %q", state.NegotiatedProtocol)
	}
	exporter, err := exportFromConn(uc)
	if err != nil {
		_ = uc.Close()
		return nil, nil, err
	}
	return uc, exporter, nil
}

func decodeECH(value string) ([]byte, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil, nil
	}
	for _, encoding := range []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	} {
		if decoded, err := encoding.DecodeString(value); err == nil && len(decoded) > 0 {
			return decoded, nil
		}
	}
	return nil, fmt.Errorf("snell ech-tls invalid ech config")
}

var fingerprints = map[string]utls.ClientHelloID{
	"chrome":  utls.HelloChrome_Auto,
	"edge":    utls.HelloEdge_Auto,
	"firefox": utls.HelloFirefox_Auto,
	"safari":  utls.HelloSafari_Auto,
	"ios":     utls.HelloIOS_Auto,
	"android": utls.HelloAndroid_11_OkHttp,
	"random":  utls.HelloRandomizedALPN,
	"":        utls.HelloChrome_Auto,
}

func clientHelloID(name string) utls.ClientHelloID {
	if id, ok := fingerprints[strings.ToLower(strings.TrimSpace(name))]; ok {
		return id
	}
	return utls.HelloChrome_Auto
}

func exportFromConn(conn *utls.UConn) ([]byte, error) {
	if conn == nil || conn.Conn == nil {
		return nil, fmt.Errorf("snell ech-tls exporter unavailable")
	}
	ekm, err := connEKM(conn.Conn)
	if err != nil {
		return nil, err
	}
	out, err := ekm(identity.ExporterLabel, nil, identity.ExporterSize)
	if err != nil {
		return nil, fmt.Errorf("snell ech-tls exporter: %w", err)
	}
	if len(out) != identity.ExporterSize {
		return nil, fmt.Errorf("snell ech-tls exporter length %d", len(out))
	}
	return out, nil
}

// connEKM reaches the TLS keying material exporter directly: Chrome like
// hellos leave Config.Renegotiation set, which makes
// ConnectionState.ExportKeyingMaterial fail on TLS 1.3.
func connEKM(c *utls.Conn) (func(string, []byte, int) ([]byte, error), error) {
	value := reflect.ValueOf(c).Elem().FieldByName("ekm")
	if !value.IsValid() || value.Kind() != reflect.Func || value.IsNil() {
		return nil, fmt.Errorf("snell ech-tls exporter unavailable")
	}
	fn := reflect.NewAt(value.Type(), unsafe.Pointer(value.UnsafeAddr())).Elem().Interface()
	ekm, ok := fn.(func(string, []byte, int) ([]byte, error))
	if !ok || ekm == nil {
		return nil, fmt.Errorf("snell ech-tls exporter unavailable")
	}
	return ekm, nil
}
