// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package operator

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/mdlayher/ndp"
	"github.com/siderolabs/gen/channel"
	"github.com/siderolabs/gen/xslices"
	"go.uber.org/zap"
	"golang.org/x/net/ipv6"

	"github.com/siderolabs/talos/pkg/machinery/resources/network"
)

// NDPConn is the part of an NDP connection used by the NDP operator.
type NDPConn interface {
	ReadFrom() (ndp.Message, *ipv6.ControlMessage, netip.Addr, error)
	SetReadDeadline(t time.Time) error
	Close() error
}

// NDPListenerFactory opens an NDP connection on the named link.
//
// It returns the connection and the index of the link: messages received on other links are ignored.
type NDPListenerFactory func(linkName string) (NDPConn, int, error)

// ndpNonDefaultRouterValidity is how long the information of a router which is not a default
// router (router lifetime zero) is kept without being re-advertised.
//
// It is the default AdvDefaultLifetime of RFC 4861 (3 * MaxRtrAdvInterval).
const ndpNonDefaultRouterValidity = 1800 * time.Second

type ndpDNSServer struct {
	addr netip.Addr
	// expiresAt is zero for servers with infinite lifetime.
	expiresAt time.Time
}

type ndpRouter struct {
	managed bool
	// flagsExpireAt is the time after which the flags of the router no longer apply.
	flagsExpireAt time.Time
	dnsServers    []ndpDNSServer
}

// NDP watches Router Advertisements on a link and configures the networking stack accordingly:
//
//   - the DHCPv6 operator is started while any router sets the Managed flag;
//   - RDNSS (RFC 8106) DNS servers are published as resolvers for their lifetime.
//
// Addresses (SLAAC) and default routes are configured by the kernel.
//
// TODO: Other flag (stateless DHCPv6 for DNS/NTP only) and DNSSL (search domains).
//
// Information is kept per router, so that several routers on the link are merged,
// and each piece expires on its own lifetime.
type NDP struct {
	logger  *zap.Logger
	factory NDPListenerFactory

	linkName string

	mu      sync.Mutex
	routers map[netip.Addr]*ndpRouter
	// published is the information the specs are built from, updated as routers advertise and expire.
	published ndpSnapshot
}

// NewNDP creates NDP operator. A nil factory listens on ICMPv6 sockets.
func NewNDP(logger *zap.Logger, linkName string, factory NDPListenerFactory) *NDP {
	if factory == nil {
		factory = listenNDP
	}

	return &NDP{
		logger:   logger,
		factory:  factory,
		linkName: linkName,
		routers:  map[netip.Addr]*ndpRouter{},
	}
}

func listenNDP(linkName string) (NDPConn, int, error) {
	iface, err := net.InterfaceByName(linkName)
	if err != nil {
		return nil, 0, fmt.Errorf("error looking up link: %w", err)
	}

	// The link-local address might not be ready yet (DAD), so listen on the unspecified address,
	// which receives messages from all links: the control message is used to filter them.
	conn, _, err := ndp.Listen(iface, ndp.Unspecified)
	if err != nil {
		return nil, 0, fmt.Errorf("error listening for NDP: %w", err)
	}

	var filter ipv6.ICMPFilter

	filter.SetAll(true)
	filter.Accept(ipv6.ICMPTypeRouterAdvertisement)

	if err = conn.SetICMPFilter(&filter); err != nil {
		conn.Close() //nolint:errcheck

		return nil, 0, fmt.Errorf("error setting ICMPv6 filter: %w", err)
	}

	if err = conn.SetControlMessage(ipv6.FlagInterface|ipv6.FlagHopLimit, true); err != nil {
		conn.Close() //nolint:errcheck

		return nil, 0, fmt.Errorf("error enabling control messages: %w", err)
	}

	return conn, iface.Index, nil
}

// Prefix returns unique operator prefix which gets prepended to each spec.
func (d *NDP) Prefix() string {
	return fmt.Sprintf("ndp/%s", d.linkName)
}

// Run listens until the operator is stopped or the listener fails.
//
// The controller restarts the operator if it stops on its own.
func (d *NDP) Run(ctx context.Context, notifyCh chan<- struct{}) {
	defer d.forget(ctx, notifyCh)

	if ctx.Err() != nil {
		return
	}

	conn, ifIndex, err := d.factory(d.linkName)
	if err == nil {
		err = d.receive(ctx, conn, ifIndex, notifyCh)
	}

	if err != nil && ctx.Err() == nil {
		d.logger.Warn("NDP listener failed", zap.String("link", d.linkName), zap.Error(err))
	}
}

// receive reads until the connection or the context fails.
//
// The read deadline is the next expiry, so a single goroutine both receives and ages out information.
func (d *NDP) receive(ctx context.Context, conn NDPConn, ifIndex int, notifyCh chan<- struct{}) error {
	stop := context.AfterFunc(ctx, func() { conn.Close() }) //nolint:errcheck

	defer func() {
		stop()
		conn.Close() //nolint:errcheck
	}()

	for ctx.Err() == nil {
		if err := conn.SetReadDeadline(d.expire(ctx, notifyCh)); err != nil {
			return err
		}

		msg, cm, src, err := conn.ReadFrom()
		if err != nil {
			if errors.Is(err, os.ErrDeadlineExceeded) {
				continue
			}

			return err
		}

		ra, ok := msg.(*ndp.RouterAdvertisement)
		if !ok {
			continue
		}

		if reason := validateRA(cm, src, ifIndex); reason != "" {
			d.logger.Debug("dropping router advertisement", zap.String("link", d.linkName), zap.Stringer("source", src), zap.String("reason", reason))

			continue
		}

		if d.update(src, ra, time.Now()) && !channel.SendWithContext(ctx, notifyCh, struct{}{}) {
			return ctx.Err()
		}
	}

	return ctx.Err()
}

// validateRA checks a router advertisement as RFC 4861, section 6.1.2 requires
// (the message itself is validated when it is parsed), returning why it is invalid.
func validateRA(cm *ipv6.ControlMessage, src netip.Addr, ifIndex int) string {
	switch {
	case cm == nil:
		return "no control message"
	case cm.IfIndex != ifIndex:
		return "received on another link"
	case cm.HopLimit != ndp.HopLimit:
		return "hop limit is not 255"
	case !src.Is6() || !src.IsLinkLocalUnicast():
		return "source is not link-local"
	}

	return ""
}

// update applies a router advertisement received at now, reporting whether the published specs changed.
func (d *NDP) update(src netip.Addr, ra *ndp.RouterAdvertisement, now time.Time) bool {
	d.mu.Lock()
	defer d.mu.Unlock()

	src = src.WithZone("")

	router := d.routers[src]
	if router == nil {
		router = &ndpRouter{}
		d.routers[src] = router
	}

	router.managed = ra.ManagedConfiguration

	validity := ra.RouterLifetime
	if validity == 0 {
		validity = ndpNonDefaultRouterValidity
	}

	router.flagsExpireAt = now.Add(validity)

	// RFC 8106, section 5.3.1: servers are added or have their lifetime updated,
	// a zero lifetime removes them, and servers not advertised keep their current lifetime.
	for _, option := range ra.Options {
		rdnss, ok := option.(*ndp.RecursiveDNSServer)
		if !ok {
			continue
		}

		for _, addr := range rdnss.Servers {
			router.dnsServers = slices.DeleteFunc(router.dnsServers, func(server ndpDNSServer) bool { return server.addr == addr })

			switch rdnss.Lifetime {
			case 0:
			case ndp.Infinity:
				router.dnsServers = append(router.dnsServers, ndpDNSServer{addr: addr})
			default:
				router.dnsServers = append(router.dnsServers, ndpDNSServer{addr: addr, expiresAt: now.Add(rdnss.Lifetime)})
			}
		}
	}

	return d.publish(now)
}

// expire drops information which timed out, notifying the controller if specs changed,
// and reports when the next piece of information expires (the zero time if none).
func (d *NDP) expire(ctx context.Context, notifyCh chan<- struct{}) time.Time {
	now := time.Now()

	d.mu.Lock()

	var next time.Time

	nextExpiry := func(t time.Time) {
		if !t.IsZero() && (next.IsZero() || t.Before(next)) {
			next = t
		}
	}

	for addr, router := range d.routers {
		router.dnsServers = slices.DeleteFunc(router.dnsServers, func(server ndpDNSServer) bool {
			return !server.expiresAt.IsZero() && !server.expiresAt.After(now)
		})

		if !router.flagsExpireAt.After(now) {
			router.managed = false
		}

		if router.flagsExpireAt.After(now) {
			nextExpiry(router.flagsExpireAt)
		} else if len(router.dnsServers) == 0 {
			delete(d.routers, addr)

			continue
		}

		for _, server := range router.dnsServers {
			nextExpiry(server.expiresAt)
		}
	}

	changed := d.publish(now)

	d.mu.Unlock()

	if changed {
		channel.SendWithContext(ctx, notifyCh, struct{}{})
	}

	return next
}

// forget discards observations and wakes the controller to remove the published specs.
func (d *NDP) forget(ctx context.Context, notifyCh chan<- struct{}) {
	d.mu.Lock()

	clear(d.routers)

	changed := d.publish(time.Now())

	d.mu.Unlock()

	if changed {
		channel.SendWithContext(ctx, notifyCh, struct{}{})
	}
}

type ndpSnapshot struct {
	managed    bool
	dnsServers []netip.Addr
}

func (s ndpSnapshot) equal(other ndpSnapshot) bool {
	return s.managed == other.managed && slices.Equal(s.dnsServers, other.dnsServers)
}

// snapshot computes the information valid at now. It must be called with the lock held.
//
// DNS servers are ordered by router address, then in the order they were advertised.
func (d *NDP) snapshot(now time.Time) ndpSnapshot {
	var s ndpSnapshot

	addrs := make([]netip.Addr, 0, len(d.routers))

	for addr := range d.routers {
		addrs = append(addrs, addr)
	}

	slices.SortFunc(addrs, netip.Addr.Compare)

	for _, addr := range addrs {
		router := d.routers[addr]

		if router.managed && router.flagsExpireAt.After(now) {
			s.managed = true
		}

		for _, server := range router.dnsServers {
			if !server.expiresAt.IsZero() && !server.expiresAt.After(now) {
				continue
			}

			if !slices.Contains(s.dnsServers, server.addr) {
				s.dnsServers = append(s.dnsServers, server.addr)
			}
		}
	}

	return s
}

// publish updates the published information, reporting whether it changed. It must be called with the lock held.
func (d *NDP) publish(now time.Time) bool {
	s := d.snapshot(now)

	if s.equal(d.published) {
		return false
	}

	d.published = s

	return true
}

func (d *NDP) current() ndpSnapshot {
	d.mu.Lock()
	defer d.mu.Unlock()

	return ndpSnapshot{
		managed:    d.published.managed,
		dnsServers: slices.Clone(d.published.dnsServers),
	}
}

// AddressSpecs implements Operator interface.
func (d *NDP) AddressSpecs() []network.AddressSpecSpec {
	return nil
}

// LinkSpecs implements Operator interface.
func (d *NDP) LinkSpecs() []network.LinkSpecSpec {
	return nil
}

// RouteSpecs implements Operator interface.
func (d *NDP) RouteSpecs() []network.RouteSpecSpec {
	return nil
}

// HostnameSpecs implements Operator interface.
func (d *NDP) HostnameSpecs() []network.HostnameSpecSpec {
	return nil
}

// ResolverSpecs implements Operator interface.
func (d *NDP) ResolverSpecs() []network.ResolverSpecSpec {
	s := d.current()

	if len(s.dnsServers) == 0 {
		return nil
	}

	// link-local servers are published as is, like DHCPv6 does
	return []network.ResolverSpecSpec{
		{
			NameServers: xslices.Map(s.dnsServers, func(addr netip.Addr) network.NameServerSpec {
				return network.NameServerSpec{Addr: addr}
			}),
			ConfigLayer: network.ConfigOperator,
		},
	}
}

// TimeServerSpecs implements Operator interface.
func (d *NDP) TimeServerSpecs() []network.TimeServerSpecSpec {
	return nil
}

// LLDPNeighborSpecs implements Operator interface.
func (d *NDP) LLDPNeighborSpecs() []network.LLDPNeighborSpec {
	return nil
}

// OperatorSpecs implements Operator interface.
//
// The DHCPv6 operator runs while any router on the link sets the Managed flag.
func (d *NDP) OperatorSpecs() []network.OperatorSpecSpec {
	if !d.current().managed {
		return nil
	}

	return []network.OperatorSpecSpec{
		{
			Operator:  network.OperatorDHCP6,
			LinkName:  d.linkName,
			RequireUp: true,
			DHCP6: network.DHCP6OperatorSpec{
				// DHCPv6 doesn't configure routes (they come from router advertisements and are
				// installed by the kernel), so the metric is not used, but keep it consistent
				// with the DHCPv6 operator configured by default elsewhere.
				RouteMetric: network.DefaultRouteMetric,
			},
			ConfigLayer: network.ConfigOperator,
		},
	}
}
