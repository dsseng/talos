// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package operator_test

import (
	"context"
	"io"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/mdlayher/ndp"
	"github.com/siderolabs/gen/xslices"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap/zaptest"
	"golang.org/x/net/ipv6"

	"github.com/siderolabs/talos/internal/app/machined/pkg/controllers/network/operator"
	"github.com/siderolabs/talos/pkg/machinery/resources/network"
)

const ndpTestIfIndex = 3

var (
	router1 = netip.MustParseAddr("fe80::1")
	router2 = netip.MustParseAddr("fe80::2")
	dns1    = netip.MustParseAddr("2001:db8::53")
	dns2    = netip.MustParseAddr("2001:db8::54")
	dns3    = netip.MustParseAddr("2001:db8::55")
)

type ndpRead struct {
	msg ndp.Message
	cm  *ipv6.ControlMessage
	src netip.Addr
	err error
}

// testNDPConn honors read deadlines, as the operator relies on them to expire information.
type testNDPConn struct {
	reads  chan ndpRead
	closed chan struct{}
	once   sync.Once

	mu       sync.Mutex
	deadline time.Time
}

func newTestNDPConn() *testNDPConn {
	return &testNDPConn{reads: make(chan ndpRead), closed: make(chan struct{})}
}

func (conn *testNDPConn) SetReadDeadline(deadline time.Time) error {
	conn.mu.Lock()
	defer conn.mu.Unlock()

	conn.deadline = deadline

	return nil
}

func (conn *testNDPConn) ReadFrom() (ndp.Message, *ipv6.ControlMessage, netip.Addr, error) {
	conn.mu.Lock()
	deadline := conn.deadline
	conn.mu.Unlock()

	var expired <-chan time.Time

	if !deadline.IsZero() {
		timer := time.NewTimer(time.Until(deadline))
		defer timer.Stop()

		expired = timer.C
	}

	select {
	case read := <-conn.reads:
		return read.msg, read.cm, read.src, read.err
	case <-expired:
		return nil, nil, netip.Addr{}, os.ErrDeadlineExceeded
	case <-conn.closed:
		return nil, nil, netip.Addr{}, io.EOF
	}
}

func (conn *testNDPConn) Close() error {
	conn.once.Do(func() { close(conn.closed) })

	return nil
}

type ndpTest struct {
	t             *testing.T
	op            *operator.NDP
	conn          *testNDPConn
	cancel        context.CancelFunc
	done          chan struct{}
	notifications atomic.Int32
}

func newNDPTest(t *testing.T, factory operator.NDPListenerFactory) *ndpTest {
	t.Helper()

	ctx, cancel := context.WithCancel(t.Context())

	fixture := &ndpTest{t: t, conn: newTestNDPConn(), cancel: cancel, done: make(chan struct{})}

	if factory == nil {
		factory = func(linkName string) (operator.NDPConn, int, error) {
			require.Equal(t, "eth0", linkName)

			return fixture.conn, ndpTestIfIndex, nil
		}
	}

	fixture.op = operator.NewNDP(zaptest.NewLogger(t), "eth0", factory)

	notify := make(chan struct{})

	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-notify:
				fixture.notifications.Add(1)
			}
		}
	}()

	go func() {
		defer close(fixture.done)

		fixture.op.Run(ctx, notify)
	}()

	return fixture
}

func validCM() *ipv6.ControlMessage {
	return &ipv6.ControlMessage{IfIndex: ndpTestIfIndex, HopLimit: ndp.HopLimit}
}

// send delivers a router advertisement and waits for the operator to process it.
func (fixture *ndpTest) send(src netip.Addr, ra *ndp.RouterAdvertisement) {
	fixture.sendWith(ndpRead{msg: ra, cm: validCM(), src: src})
}

func (fixture *ndpTest) sendWith(read ndpRead) {
	fixture.conn.reads <- read

	synctest.Wait()
}

func advance(duration time.Duration) {
	<-time.NewTimer(duration).C

	synctest.Wait()
}

func ra(managed bool, lifetime time.Duration, options ...ndp.Option) *ndp.RouterAdvertisement {
	return &ndp.RouterAdvertisement{
		CurrentHopLimit:      64,
		ManagedConfiguration: managed,
		RouterLifetime:       lifetime,
		Options:              options,
	}
}

func rdnss(lifetime time.Duration, servers ...netip.Addr) *ndp.RecursiveDNSServer {
	return &ndp.RecursiveDNSServer{Lifetime: lifetime, Servers: servers}
}

func dnsServers(op *operator.NDP) []netip.Addr {
	specs := op.ResolverSpecs()
	if len(specs) == 0 {
		return nil
	}

	return xslices.Map(specs[0].NameServers, func(ns network.NameServerSpec) netip.Addr { return ns.Addr })
}

func TestNDPManaged(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		fixture := newNDPTest(t, nil)
		defer fixture.cancel()

		synctest.Wait()
		require.Empty(t, fixture.op.OperatorSpecs())

		fixture.send(router1, ra(false, 30*time.Second))
		require.Empty(t, fixture.op.OperatorSpecs(), "no Managed flag, no DHCPv6")
		require.Zero(t, fixture.notifications.Load(), "nothing published, the controller is not woken")

		fixture.send(router1, ra(true, 30*time.Second))
		require.Equal(t, []network.OperatorSpecSpec{
			{
				Operator:  network.OperatorDHCP6,
				LinkName:  "eth0",
				RequireUp: true,
				DHCP6: network.DHCP6OperatorSpec{
					RouteMetric: network.DefaultRouteMetric,
				},
				ConfigLayer: network.ConfigOperator,
			},
		}, fixture.op.OperatorSpecs())
		require.EqualValues(t, 1, fixture.notifications.Load())

		// periodic re-advertisement extends the lifetime without waking the controller
		advance(20 * time.Second)
		fixture.send(router1, ra(true, 30*time.Second))
		require.EqualValues(t, 1, fixture.notifications.Load())

		advance(20 * time.Second)
		require.Len(t, fixture.op.OperatorSpecs(), 1, "lifetime was extended")

		// the router clears the flag
		fixture.send(router1, ra(false, 30*time.Second))
		require.Empty(t, fixture.op.OperatorSpecs())
		require.EqualValues(t, 2, fixture.notifications.Load())

		// and sets it again, then stops advertising
		fixture.send(router1, ra(true, 30*time.Second))
		require.Len(t, fixture.op.OperatorSpecs(), 1)

		advance(29 * time.Second)
		require.Len(t, fixture.op.OperatorSpecs(), 1)

		advance(2 * time.Second)
		require.Empty(t, fixture.op.OperatorSpecs(), "router lifetime expired")
		require.EqualValues(t, 4, fixture.notifications.Load(), "expiry wakes the controller")
	})
}

func TestNDPManagedNonDefaultRouter(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		fixture := newNDPTest(t, nil)
		defer fixture.cancel()

		// router lifetime zero means not a default router, but the flags still apply
		fixture.send(router1, ra(true, 0))
		require.Len(t, fixture.op.OperatorSpecs(), 1)

		advance(29 * time.Minute)
		require.Len(t, fixture.op.OperatorSpecs(), 1)

		advance(2 * time.Minute)
		require.Empty(t, fixture.op.OperatorSpecs())
	})
}

func TestNDPRDNSS(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		fixture := newNDPTest(t, nil)
		defer fixture.cancel()

		fixture.send(router1, ra(false, 30*time.Second, rdnss(60*time.Second, dns1, dns2)))
		require.Equal(t, []network.ResolverSpecSpec{
			{
				NameServers: []network.NameServerSpec{{Addr: dns1}, {Addr: dns2}},
				ConfigLayer: network.ConfigOperator,
			},
		}, fixture.op.ResolverSpecs())

		specs := fixture.op.ResolverSpecs()
		specs[0].NameServers[0].Addr = dns3
		require.Equal(t, []netip.Addr{dns1, dns2}, dnsServers(fixture.op), "results are independently owned")

		// RDNSS lifetime is independent of the router lifetime
		advance(40 * time.Second)
		require.Equal(t, []netip.Addr{dns1, dns2}, dnsServers(fixture.op))

		// a server which is not re-advertised keeps its lifetime, the advertised one is extended
		fixture.send(router1, ra(false, 30*time.Second, rdnss(60*time.Second, dns2)))

		advance(21 * time.Second)
		require.Equal(t, []netip.Addr{dns2}, dnsServers(fixture.op), "dns1 expired")

		// zero lifetime removes the server
		fixture.send(router1, ra(false, 30*time.Second, rdnss(0, dns2)))
		require.Empty(t, fixture.op.ResolverSpecs())

		// infinite lifetime never expires, even when the router goes away
		fixture.send(router1, ra(false, 30*time.Second, rdnss(ndp.Infinity, dns3)))

		advance(24 * time.Hour)
		require.Equal(t, []netip.Addr{dns3}, dnsServers(fixture.op))
	})
}

func TestNDPMultipleRouters(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		fixture := newNDPTest(t, nil)
		defer fixture.cancel()

		fixture.send(router2, ra(false, 100*time.Second, rdnss(100*time.Second, dns2, dns3)))
		fixture.send(router1, ra(true, 30*time.Second, rdnss(30*time.Second, dns1, dns2)))

		require.Equal(t, []netip.Addr{dns1, dns2, dns3}, dnsServers(fixture.op), "merged, ordered by router, deduplicated")
		require.Len(t, fixture.op.OperatorSpecs(), 1, "any router setting Managed starts DHCPv6")

		// one router's advertisement doesn't clear another's information
		fixture.send(router2, ra(false, 100*time.Second))
		require.Len(t, fixture.op.OperatorSpecs(), 1)
		require.Equal(t, []netip.Addr{dns1, dns2, dns3}, dnsServers(fixture.op))

		advance(31 * time.Second)
		require.Empty(t, fixture.op.OperatorSpecs(), "router1 expired")
		require.Equal(t, []netip.Addr{dns2, dns3}, dnsServers(fixture.op), "router2 servers remain")

		advance(70 * time.Second)
		require.Empty(t, fixture.op.ResolverSpecs())
	})
}

func TestNDPValidation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		fixture := newNDPTest(t, nil)
		defer fixture.cancel()

		advertisement := ra(true, 30*time.Second, rdnss(30*time.Second, dns1))

		for _, read := range []ndpRead{
			{msg: advertisement, cm: nil, src: router1},
			{msg: advertisement, cm: &ipv6.ControlMessage{IfIndex: ndpTestIfIndex + 1, HopLimit: ndp.HopLimit}, src: router1},
			{msg: advertisement, cm: &ipv6.ControlMessage{IfIndex: ndpTestIfIndex, HopLimit: 64}, src: router1},
			{msg: advertisement, cm: validCM(), src: netip.MustParseAddr("2001:db8::1")},
			{msg: advertisement, cm: validCM(), src: netip.MustParseAddr("169.254.0.1")},
			{msg: &ndp.RouterSolicitation{}, cm: validCM(), src: router1},
		} {
			fixture.sendWith(read)
		}

		require.Empty(t, fixture.op.OperatorSpecs())
		require.Empty(t, fixture.op.ResolverSpecs())
		require.Zero(t, fixture.notifications.Load())

		// zone of the source is ignored, so the same router is not seen twice
		fixture.send(router1.WithZone("eth0"), advertisement)
		fixture.send(router1, ra(false, 30*time.Second))
		require.Empty(t, fixture.op.OperatorSpecs())
	})
}

func TestNDPCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		fixture := newNDPTest(t, nil)

		fixture.send(router1, ra(true, 30*time.Second, rdnss(30*time.Second, dns1)))
		require.Len(t, fixture.op.OperatorSpecs(), 1)

		fixture.cancel()
		<-fixture.done

		require.Empty(t, fixture.op.OperatorSpecs(), "stopped operator forgets routers")
		require.Empty(t, fixture.op.ResolverSpecs())
	})
}

func TestNDPReadFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		fixture := newNDPTest(t, nil)
		defer fixture.cancel()

		fixture.send(router1, ra(true, 30*time.Second))
		require.Len(t, fixture.op.OperatorSpecs(), 1)

		fixture.conn.reads <- ndpRead{err: io.ErrUnexpectedEOF}

		<-fixture.done

		require.Empty(t, fixture.op.OperatorSpecs(), "failed operator forgets routers, the controller restarts it")
	})
}

func TestNDPListenFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var attempts atomic.Int32

		fixture := newNDPTest(t, func(string) (operator.NDPConn, int, error) {
			attempts.Add(1)

			return nil, 0, io.ErrUnexpectedEOF
		})
		defer fixture.cancel()

		<-fixture.done

		require.EqualValues(t, 1, attempts.Load())
		require.Empty(t, fixture.op.OperatorSpecs())
	})
}
