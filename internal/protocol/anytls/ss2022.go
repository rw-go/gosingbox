package anytls

import (
	"context"
	"net"
	"strconv"
	"strings"

	"github.com/anytls/sing-anytls/session"
	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common"
	N "github.com/sagernet/sing/common/network"
)

// TrackSS2022 selects the copy size per stream after routing. Streams sharing
// one AnyTLS session may use different outbounds.
func TrackSS2022(router adapter.Router, outbounds []option.Outbound) {
	var tags ss2022Routes
	for i, ob := range outbounds {
		opts, ok := ob.Options.(*option.ShadowsocksOutboundOptions)
		if !ok || !strings.HasPrefix(opts.Method, "2022-") || opts.Multiplex != nil && opts.Multiplex.Enabled {
			continue
		}
		tag := ob.Tag
		if tag == "" {
			tag = strconv.Itoa(i) // same implicit tag as box.New
		}
		if tags == nil {
			tags = make(ss2022Routes)
		}
		tags[tag] = true
	}
	if len(tags) > 0 {
		router.AppendTracker(tags)
	}
}

type ss2022Routes map[string]bool

func (tags ss2022Routes) RoutedConnection(_ context.Context, conn net.Conn, metadata adapter.InboundContext, _ adapter.Rule, outbound adapter.Outbound) net.Conn {
	if metadata.InboundType == C.TypeAnyTLS && outbound != nil && outbound.Type() == C.TypeShadowsocks && tags[outbound.Tag()] {
		if stream, ok := common.Cast[*session.Stream](conn); ok {
			stream.EnableFullFrames()
		}
	}
	return conn
}

func (ss2022Routes) RoutedPacketConnection(_ context.Context, conn N.PacketConn, _ adapter.InboundContext, _ adapter.Rule, _ adapter.Outbound) N.PacketConn {
	return conn
}

func (ss2022Routes) RoutedFlow(context.Context, adapter.InboundContext, adapter.Rule, adapter.Outbound) tun.FlowTracker {
	return nil
}
