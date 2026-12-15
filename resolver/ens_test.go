package resolver

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/ethclient"
	ens "github.com/wealdtech/go-ens/v3"
)

func TestENSResolveSiteViaUniversalResolver(t *testing.T) {
	id, err := ParseADNLAddress(testADNLHex)
	if err != nil {
		t.Fatal(err)
	}
	root := []byte("\x07example\x03eth\x00")
	for _, tc := range []struct {
		name        string
		domain      string
		wire        []byte
		contenthash []byte
		want        SiteTarget
		wantErr     string
	}{
		{
			name: "ADNL root", domain: "Example.eth", wire: root,
			contenthash: EncodeContenthash(MulticodecADNL, id[:]),
			want:        SiteTarget{Codec: MulticodecADNL, ID: id},
		},
		{
			name: "TON Storage subdomain", domain: "Site.Example.eth", wire: []byte("\x04site\x07example\x03eth\x00"),
			contenthash: EncodeContenthash(MulticodecTONStorage, id[:]),
			want:        SiteTarget{Codec: MulticodecTONStorage, ID: id},
		},
		{
			name: "missing contenthash", domain: "Example.eth", wire: root,
			wantErr: "empty contenthash",
		},
		{
			name: "unrelated codec", domain: "Example.eth", wire: root,
			contenthash: EncodeContenthash(0xe3, id[:]),
			wantErr:     "no ADNL or TON Storage contenthash",
		},
		{
			name: "malformed bag ID", domain: "Example.eth", wire: root,
			contenthash: EncodeContenthash(MulticodecTONStorage, id[:31]),
			wantErr:     "invalid site payload length",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			node, err := ens.NameHash(tc.domain)
			if err != nil {
				t.Fatal(err)
			}
			inner, err := ensResolutionABI.Pack("contenthash", node)
			if err != nil {
				t.Fatal(err)
			}
			request, err := ensResolutionABI.Pack("resolve", tc.wire, inner)
			if err != nil {
				t.Fatal(err)
			}
			record, err := ensResolutionABI.Methods["contenthash"].Outputs.Pack(tc.contenthash)
			if err != nil {
				t.Fatal(err)
			}
			result, err := ensResolutionABI.Methods["resolve"].Outputs.Pack(record, common.Address{1})
			if err != nil {
				t.Fatal(err)
			}
			var calls atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				var req struct {
					ID     json.RawMessage
					Method string
					Params []json.RawMessage
				}
				var call struct {
					To    common.Address
					Input hexutil.Bytes
				}
				if err := json.NewDecoder(r.Body).Decode(&req); err != nil ||
					req.Method != "eth_call" || len(req.Params) != 2 ||
					json.Unmarshal(req.Params[0], &call) != nil || call.To != ensUniversalResolver {
					http.Error(w, "expected an eth_call to the universal resolver", http.StatusBadRequest)
					return
				}
				if !bytes.Equal(call.Input, request) {
					http.Error(w, "expected contenthash lookup", http.StatusBadRequest)
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": hexutil.Bytes(result)})
			}))
			defer server.Close()

			client, err := ethclient.DialContext(t.Context(), server.URL)
			if err != nil {
				t.Fatal(err)
			}
			resolver := &ENSResolver{client: client}
			defer resolver.Close()
			target, err := resolver.ResolveSite(tc.domain)
			if calls.Load() != 1 {
				t.Fatalf("expected one contenthash lookup, got %d calls", calls.Load())
			}
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("ResolveSite error = %v, want %q", err, tc.wantErr)
				}
			} else if err != nil {
				t.Fatal(err)
			}
			if target != tc.want {
				t.Fatalf("ResolveSite = %+v, want %+v", target, tc.want)
			}
		})
	}
}
