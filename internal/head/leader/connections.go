package leader

import (
	"net"
	"sync"
)

// Connections fences transports because removing a Service endpoint leaves
// established connections routed to the former leader
type Connections struct {
	mu      sync.Mutex
	leading bool
	open    map[*connection]struct{}
}

func NewConnections(leading bool) *Connections {
	return &Connections{leading: leading, open: make(map[*connection]struct{})}
}

func (c *Connections) IsLeading() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.leading
}

func (c *Connections) SetLeading(leading bool) {
	c.mu.Lock()
	c.leading = leading
	var stale []*connection
	if !leading {
		for conn := range c.open {
			stale = append(stale, conn)
		}
		clear(c.open)
	}
	c.mu.Unlock()
	for _, conn := range stale {
		_ = conn.Close()
	}
}

func (c *Connections) Listen(network, address string) (net.Listener, error) {
	return c.listen(network, address, false)
}

// ListenHTTP allows readiness checks on standby; handlers must gate other
// requests with IsLeading, including requests on existing keepalive connections
func (c *Connections) ListenHTTP(network, address string) (net.Listener, error) {
	return c.listen(network, address, true)
}

func (c *Connections) listen(network, address string, standby bool) (net.Listener, error) {
	ln, err := net.Listen(network, address)
	if err != nil {
		return nil, err
	}
	return &fencedListener{Listener: ln, owner: c, standby: standby}, nil
}

type fencedListener struct {
	net.Listener
	owner   *Connections
	standby bool
}

func (l *fencedListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		l.owner.mu.Lock()
		if !l.owner.leading && !l.standby {
			l.owner.mu.Unlock()
			_ = conn.Close()
			continue
		}
		wrapped := &connection{Conn: conn, owner: l.owner}
		l.owner.open[wrapped] = struct{}{}
		l.owner.mu.Unlock()
		return wrapped, nil
	}
}

type connection struct {
	net.Conn
	owner *Connections
}

func (c *connection) Close() error {
	c.owner.mu.Lock()
	delete(c.owner.open, c)
	c.owner.mu.Unlock()
	return c.Conn.Close()
}
