package resolver

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/ethereum/go-ethereum"
	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/ethclient"
	"github.com/ethereum/go-ethereum/rpc"
	ens "github.com/wealdtech/go-ens/v3"
)

var ensUniversalResolver = common.HexToAddress("0xeEeEEEeE14D718C2B47D9923Deab1335E144EeEe")

var errENSResolverNotFound = errors.New("ENS resolver not found")

var ensResolutionABI abi.ABI

func init() {
	parsed, err := abi.JSON(strings.NewReader(`[
		{"type":"function","name":"resolve","inputs":[{"type":"bytes"},{"type":"bytes"}],"outputs":[{"type":"bytes"},{"type":"address"}]},
		{"type":"function","name":"contenthash","inputs":[{"type":"bytes32"}],"outputs":[{"type":"bytes"}]},
		{"type":"error","name":"ResolverNotFound","inputs":[{"type":"bytes"}]}
	]`))
	if err != nil {
		panic("failed to parse ENS resolution ABI: " + err.Error())
	}
	ensResolutionABI = parsed

	RegisterChain(ChainConfig{
		TLD:       ".eth",
		Name:      "Ethereum ENS",
		RecordKey: "contenthash",
		DefaultRPCs: []string{
			"https://ethereum-rpc.publicnode.com",
			"https://eth.drpc.org",
			"https://1rpc.io/eth",
		},
		NewResolver: func(rpcURL string) (Resolver, error) {
			return newENSResolver(rpcURL)
		},
	})
}

type ENSResolver struct {
	client *ethclient.Client
}

func newENSResolver(rpcURL string) (*ENSResolver, error) {
	client, err := dialEVMWithFallback(rpcURL, ".eth")
	if err != nil {
		return nil, err
	}
	return &ENSResolver{client: client}, nil
}

func (r *ENSResolver) Resolve(domain string) (string, error) {
	target, err := r.ResolveSite(domain)
	if err != nil {
		return "", err
	}
	if target.Codec != MulticodecADNL {
		return "", fmt.Errorf("%q resolves to TON Storage, not ADNL", domain)
	}
	return fmt.Sprintf("%x", target.ID), nil
}

func (r *ENSResolver) ResolveSite(domain string) (SiteTarget, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	name, err := ens.Normalize(domain)
	if err != nil {
		return SiteTarget{}, fmt.Errorf("normalize %q: %w", domain, err)
	}
	node, err := ens.NameHash(name)
	if err != nil {
		return SiteTarget{}, fmt.Errorf("namehash %q: %w", domain, err)
	}
	var wire []byte
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 255 {
			return SiteTarget{}, fmt.Errorf("invalid ENS label length in %q", domain)
		}
		wire = append(wire, byte(len(label)))
		wire = append(wire, label...)
	}
	wire = append(wire, 0)

	recordCall, err := ensResolutionABI.Pack("contenthash", node)
	if err != nil {
		return SiteTarget{}, err
	}
	call, err := ensResolutionABI.Pack("resolve", wire, recordCall)
	if err != nil {
		return SiteTarget{}, err
	}
	out, err := r.client.CallContract(ctx, ethereum.CallMsg{To: &ensUniversalResolver, Data: call}, nil)
	if err != nil {
		var rpcErr rpc.DataError
		if errors.As(err, &rpcErr) {
			encoded, _ := rpcErr.ErrorData().(string)
			revert, decodeErr := hexutil.Decode(encoded)
			notFound := ensResolutionABI.Errors["ResolverNotFound"]
			if decodeErr == nil && bytes.HasPrefix(revert, notFound.ID[:4]) {
				err = errENSResolverNotFound
			}
		}
		return SiteTarget{}, fmt.Errorf("read ENS contenthash for %q: %w", name, err)
	}
	resolved, err := ensResolutionABI.Unpack("resolve", out)
	if err != nil {
		return SiteTarget{}, fmt.Errorf("decode ENS response for %q: %w", name, err)
	}
	value, err := ensResolutionABI.Unpack("contenthash", resolved[0].([]byte))
	if err != nil {
		return SiteTarget{}, fmt.Errorf("decode ENS contenthash for %q: %w", name, err)
	}
	target, ok, err := ExtractSiteFromContenthash(value[0].([]byte))
	if err != nil {
		return SiteTarget{}, fmt.Errorf("ENS contenthash for %q: %w", name, err)
	}
	if !ok {
		return SiteTarget{}, fmt.Errorf("no ADNL or TON Storage contenthash for %q", name)
	}
	return target, nil
}

func (r *ENSResolver) Close() {
	r.client.Close()
}
