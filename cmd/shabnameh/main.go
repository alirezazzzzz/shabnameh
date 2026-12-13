package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"strings"

	"shabnameh"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Println("usage: shabnameh <serve|client|probe> [flags]")
		os.Exit(1)
	}
	switch os.Args[1] {
	case "serve":
		fs := flag.NewFlagSet("serve", flag.ExitOnError)
		zone := fs.String("zone", "", "tunnel zone, e.g. t1.example.net")
		secret := fs.String("secret", "", "shared secret")
		mode := fs.String("mode", "aaaa", "aaaa|https|txt|mixed")
		listen := fs.String("listen", ":53", "UDP listen addr")
		rrset := fs.Int("rrset-cap", 8, "max records per response")
		fs.Parse(os.Args[2:])
		srv := shabnameh.NewServer(shabnameh.ServerConfig{
			Zone: *zone, Secret: *secret, Mode: *mode, RRsetCap: *rrset})
		log.Printf("shabnameh server zone=%s mode=%s listen=%s", *zone, *mode, *listen)
		log.Fatal(srv.ServeUDP(*listen))
	case "client":
		fs := flag.NewFlagSet("client", flag.ExitOnError)
		zones := fs.String("zones", "", "comma-separated zones")
		secret := fs.String("secret", "", "shared secret")
		resolvers := fs.String("resolvers", "", "comma-separated resolver ip:port list")
		proxy := fs.String("proxy", "127.0.0.1:1080", "SOCKS5+HTTP proxy addr")
		pipeline := fs.Int("pipeline", 8, "queries in flight")
		dup := fs.Bool("duplicate", false, "duplicate queries via 2 resolvers")
		labelMode := fs.String("label-mode", "lowent", "lowent|base32 (legacy)")
		maxQPS := fs.Float64("max-qps", 0, "aggregate query-rate cap (0=2000)")
		fs.Parse(os.Args[2:])
		client := shabnameh.NewClient(shabnameh.ClientConfig{
			Zones: strings.Split(*zones, ","), Secret: *secret,
			Resolvers: strings.Split(*resolvers, ","), Pipeline: *pipeline,
			Duplicate: *dup, Compress: true, LabelMode: *labelMode, MaxQPS: *maxQPS})
		client.Start()
		log.Printf("shabnameh client proxy=%s zones=%s", *proxy, *zones)
		log.Fatal(client.ServeProxy(*proxy))
	case "probe":
		fs := flag.NewFlagSet("probe", flag.ExitOnError)
		zone := fs.String("zone", "", "tunnel zone")
		secret := fs.String("secret", "", "shared secret")
		resolvers := fs.String("resolvers", "", "comma-separated resolver ip:port list")
		fs.Parse(os.Args[2:])
		for _, r := range shabnameh.ProbeResolvers(shabnameh.UDPTransport{},
			strings.Split(*resolvers, ","), *zone, *secret) {
			fmt.Println(r)
		}
	default:
		fmt.Println("usage: shabnameh <serve|client|probe> [flags]")
		os.Exit(1)
	}
}
