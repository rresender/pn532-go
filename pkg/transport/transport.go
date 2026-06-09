package transport

type Transport interface {
	Write([]byte) error
	Read() ([]byte, error)
	Close() error
}
