package plan

// The traffic that must keep passing whatever a plan changes (D343): the
// person's login, and what the device's authentication servers answer it.
// Both are read from the rendering and from the device's own statements: a
// device may use a server, or listen on a port, that tacctl's configuration
// does not name, and a login depends on it all the same.

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/rett/tacctl/internal/devconf"
	"github.com/rett/tacctl/internal/devconf/filtereval"
)

// flow is one kind of traffic that must keep passing between the device and
// a peer: a connection to a port of the device that the peer opens (a login),
// or one the device opens to a port of the peer (an authentication server).
type flow struct {
	what  string
	peer  netip.Addr
	proto int
	// port is the port of the service, at the device for a login, at the peer
	// for a server.
	port      int
	peerOpens bool
	// login is set for the person's login (the flows of --from). The rule's
	// "did not accept it before" (4) is no proof for it: a login that works
	// was accepted on its way, so a filter that does not accept it from
	// --from says that the device sees it from another address.
	login bool
	// unknown is set when that is so: the packets stand for every address of
	// the peer's family.
	unknown bool
}

// packets are the packets of the flow that cross a filter: an input filter
// sees what enters the device, an output filter what leaves it (the mirror
// image). The one that opens a tcp connection sends its first packet (tcp
// initial) and the rest (established) to the service's port; the other end
// answers from it, established. The port the device opens a connection from is
// an ephemeral one; the peer's is not known.
func (f flow) packets(output bool) []filtereval.Packet {
	role := filtereval.Source
	if output {
		role = filtereval.Destination
	}
	other := 0
	if !f.peerOpens {
		other = filtereval.Ephemeral
	}
	// the packets of the one that opens the connection are the request
	request := f.peerOpens == !output
	pk := filtereval.Packet{Addr: f.peer, Role: role, Proto: f.proto, SrcPort: other, DstPort: f.port}
	if f.unknown {
		pk.Range = netip.PrefixFrom(f.peer, 0).Masked()
		pk.Addr = pk.Range.Addr()
	}
	if !request {
		pk.SrcPort, pk.DstPort = f.port, other
	}
	if f.proto != filtereval.ProtoTCP {
		return []filtereval.Packet{pk}
	}
	pk.TCP = filtereval.TCPEstablished
	if !request {
		return []filtereval.Packet{pk}
	}
	first := pk
	first.TCP = filtereval.TCPInitial
	return []filtereval.Packet{first, pk}
}

// describe is a packet in words, for a reason.
func describe(pk filtereval.Packet) string {
	proto := map[int]string{filtereval.ProtoTCP: "tcp", filtereval.ProtoUDP: "udp"}[pk.Proto]
	if proto == "" {
		proto = "ip"
	}
	dir := "from"
	if pk.Role == filtereval.Destination {
		dir = "to"
	}
	addr := pk.Addr.String()
	switch r := pk.Range; {
	case r.IsValid() && r.Bits() == 0:
		addr = "an address tacctl does not know"
	case r.IsValid() && r.Bits() < r.Addr().BitLen():
		addr = r.String()
	}
	s := proto + " " + dir + " " + addr
	switch {
	case pk.DstPort > 0:
		s += " to port " + strconv.Itoa(pk.DstPort)
	case pk.SrcPort > 0:
		s += " from port " + strconv.Itoa(pk.SrcPort)
	}
	switch pk.TCP {
	case filtereval.TCPInitial:
		s += " (opening a connection)"
	case filtereval.TCPEstablished:
		s += " (within a connection)"
	}
	return s
}

// flows are the traffic that must keep passing: the person's login from the
// address tacctl reaches the device from (when there is one), and what the
// authentication servers answer. bad is set when --from is given and is not an
// address.
func (p *planner) flows() (fl []flow, fromGiven, bad bool) {
	if p.opt.From != "" {
		if a, err := netip.ParseAddr(p.opt.From); err == nil {
			a = a.Unmap()
			fromGiven = true
			for _, port := range p.loginPorts() {
				fl = append(fl, flow{what: fmt.Sprintf("the address you are logged in from (%s) reaching tcp port %d", a, port),
					peer: a, proto: filtereval.ProtoTCP, port: port, peerOpens: true, login: true})
			}
		} else {
			bad = true
		}
	}
	return append(fl, p.authFlows()...), fromGiven, bad
}

// loginPorts are the tcp ports of the device the person's session may use: ssh
// (22, the port the registry has and the one the device's own service is set
// to), and NETCONF's where the device or the scope uses NETCONF.
func (p *planner) loginPorts() []int {
	ports := []int{22}
	if p.opt.SSHPort > 0 {
		ports = append(ports, p.opt.SSHPort)
	}
	netconf := func(l string) bool { return strings.Contains(l, "netconf") }
	if slices.ContainsFunc(p.expected(devconf.SectionNetconf).Lines, netconf) || slices.ContainsFunc(p.cur.Sections[devconf.SectionNetconf].Lines, netconf) {
		ports = append(ports, 830)
	}
	ports = append(ports, p.reading().LoginPorts...)
	slices.Sort(ports)
	return slices.Compact(ports)
}

// authFlows are the flows of the authentication servers, those of the
// rendering and those of the device's own aaa statements: a tacplus server
// answers from tcp port 49 (or the port stated), a radius server from its
// authentication and accounting ports (1812 and 1813 unless stated), over udp.
func (p *planner) authFlows() []flow {
	var out []flow
	add := func(f flow) {
		if !slices.ContainsFunc(out, func(x flow) bool { return x.peer == f.peer && x.proto == f.proto && x.port == f.port }) {
			out = append(out, f)
		}
	}
	for _, of := range []struct {
		lines []string
		whose string
	}{{p.expected(devconf.SectionAAA).Lines, ""}, {p.cur.Sections[devconf.SectionAAA].Lines, ", one of the device's own configuration"}} {
		for _, s := range authServers(of.lines) {
			if !s.radius {
				add(flow{what: fmt.Sprintf("the tacplus server %s (tcp from port %d)%s", s.addr, s.port, of.whose), peer: s.addr, proto: filtereval.ProtoTCP, port: s.port})
				continue
			}
			for _, port := range []int{s.port, s.acctPort} {
				add(flow{what: fmt.Sprintf("the radius server %s (udp from port %d)%s", s.addr, port, of.whose), peer: s.addr, proto: filtereval.ProtoUDP, port: port})
			}
		}
	}
	return out
}

// authServer is an authentication server of a configuration.
type authServer struct {
	addr           netip.Addr
	radius         bool
	port, acctPort int
}

// authServers are the 'system tacplus-server' and 'system radius-server'
// servers of the statements that are not deactivated, with their ports.
func authServers(lines []string) []*authServer {
	var off [][]string
	for _, l := range lines {
		if t := splitTokens(l); len(t) > 1 && t[0] == "deactivate" {
			off = append(off, t[1:])
		}
	}
	var out []*authServer
	for _, l := range lines {
		t := splitTokens(l)
		if len(t) < 4 || t[0] != "set" || t[1] != "system" || t[2] != "tacplus-server" && t[2] != "radius-server" ||
			slices.ContainsFunc(off, func(o []string) bool { return pathHasPrefix(t[1:], o) }) {
			continue
		}
		a, err := netip.ParseAddr(t[3])
		if err != nil {
			continue
		}
		radius := t[2] == "radius-server"
		i := slices.IndexFunc(out, func(s *authServer) bool { return s.addr == a.Unmap() && s.radius == radius })
		if i < 0 {
			s := &authServer{addr: a.Unmap(), radius: radius, port: 49}
			if radius {
				s.port, s.acctPort = 1812, 1813
			}
			i, out = len(out), append(out, s)
		}
		if len(t) == 6 {
			if n, err := strconv.Atoi(t[5]); err == nil && n > 0 && n < 65536 {
				switch t[4] {
				case "port":
					out[i].port = n
				case "accounting-port":
					out[i].acctPort = n
				}
			}
		}
	}
	return out
}

// serversUntold reports that the read shows no authentication server of the
// device although it may have one: its login is not shown them, or the
// device's authentication order names a method that has servers.
func (p *planner) serversUntold() bool {
	lines := p.cur.Sections[devconf.SectionAAA].Lines
	if slices.ContainsFunc(lines, func(l string) bool {
		return strings.HasPrefix(l, "set system tacplus-server ") || strings.HasPrefix(l, "set system radius-server ")
	}) {
		return false
	}
	return p.unseen(devconf.HierarchyAAA) != "" || slices.ContainsFunc(lines, func(l string) bool {
		return strings.HasPrefix(l, "set system authentication-order ") && !strings.HasSuffix(l, " password")
	})
}
