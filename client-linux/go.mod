module tordns/client-linux

go 1.26.0

require (
	github.com/miekg/dns v1.1.74
	tordns/manifeste v0.0.0
)

require (
	golang.org/x/net v0.63.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
)

replace tordns/manifeste => ../outils/manifeste
