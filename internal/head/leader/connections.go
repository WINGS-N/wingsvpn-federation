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
	ln, err := net.Listen(network, address)
	if err != nil {
		return nil, err
	}
	return &fencedListener{Listener: ln, owner: c}, nil
}

type fencedListener struct {
	net.Listener
	owner *Connections
}

func (l *fencedListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		l.owner.mu.Lock()
		if !l.owner.leading {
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
