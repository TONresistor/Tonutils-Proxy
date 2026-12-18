package main

import "C"
import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/xssnick/tonutils-go/liteclient"
	"github.com/xssnick/tonutils-proxy/cmd/proxy-cli/config"
	"github.com/xssnick/tonutils-proxy/proxy"
	"log"
	"sync"
)

var GitCommit string

func main() {}

type proxyRun struct {
	cancel context.CancelFunc
	done   chan struct{}
	err    error
}

var (
	runMu  sync.Mutex
	active *proxyRun
)

//export StartProxy
func StartProxy(port C.ushort) *C.char {
	return C.CString(startProxy(uint16(port), nil))
}

//export StartProxyWithConfig
func StartProxyWithConfig(port C.ushort, configTextJSON *C.char) *C.char {
	var cfg liteclient.GlobalConfig
	if err := json.Unmarshal([]byte(C.GoString(configTextJSON)), &cfg); err != nil {
		log.Println("failed to parse config:", err.Error())
		return C.CString("PARSE_CONFIG_ERR: " + err.Error())
	}

	return C.CString(startProxy(uint16(port), &cfg))
}

//export StopProxy
func StopProxy() *C.char {
	runMu.Lock()
	run := active
	runMu.Unlock()
	if run != nil {
		run.cancel()
		<-run.done
	}
	return C.CString("OK")
}

func startProxy(port uint16, netCfg *liteclient.GlobalConfig) string {
	runMu.Lock()
	if active != nil {
		runMu.Unlock()
		return "ALREADY_STARTED"
	}
	ctx, cancel := context.WithCancel(context.Background())
	run := &proxyRun{cancel: cancel, done: make(chan struct{})}
	active = run
	runMu.Unlock()

	states := make(chan proxy.State)
	ready := make(chan struct{})
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case state := <-states:
				if state.Type == "ready" {
					close(ready)
				}
			}
		}
	}()
	go func() {
		run.err = runProxy(ctx, port, netCfg, states)
		cancel()
		runMu.Lock()
		active = nil
		close(run.done)
		runMu.Unlock()
	}()
	select {
	case <-ready:
		if ctx.Err() == nil {
			return "OK"
		}
		<-run.done
	case <-run.done:
	}
	if run.err != nil {
		return "ERR: " + run.err.Error()
	}
	return "ERR: " + context.Canceled.Error()
}

func runProxy(ctx context.Context, port uint16, netCfg *liteclient.GlobalConfig, states chan<- proxy.State) error {
	// Load config.json from CWD (same as CLI)
	cfg, err := config.LoadConfig("./")
	if err != nil {
		log.Println("failed to load config:", err.Error())
		return err
	}

	var customTunNetCfg *liteclient.GlobalConfig
	if cfg.CustomTunnelNetworkConfigPath != "" {
		customTunNetCfg, err = liteclient.GetConfigFromFile(cfg.CustomTunnelNetworkConfigPath)
		if err != nil {
			log.Println("failed to load custom net config for tun:", err.Error())
		}
	}

	var multiChainCfg *proxy.MultiChainConfig
	if cfg.Resolver != nil {
		multiChainCfg = &proxy.MultiChainConfig{
			RPCOverrides: make(map[string]string),
			Disabled:     make(map[string]bool),
		}
		for k, v := range cfg.Resolver.RPCOverrides {
			multiChainCfg.RPCOverrides[k] = v
		}
		for _, tld := range cfg.Resolver.Disabled {
			multiChainCfg.Disabled[tld] = true
		}
	}

	addr := fmt.Sprintf("127.0.0.1:%d", port)
	if netCfg != nil {
		return proxy.RunProxyWithConfig(ctx, addr, cfg.ADNLKey, states, false, "LIB "+GitCommit, netCfg, cfg.TunnelConfig, customTunNetCfg, multiChainCfg)
	}
	return proxy.RunProxy(ctx, addr, cfg.ADNLKey, states, "LIB "+GitCommit, false, "", cfg.TunnelConfig, customTunNetCfg, multiChainCfg)
}
