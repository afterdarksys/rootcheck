package main

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"sort"
	"strings"
	"time"
)

const (
	typeA      uint16 = 1
	typeNS     uint16 = 2
	typeCNAME  uint16 = 5
	typeSOA    uint16 = 6
	typeTXT    uint16 = 16
	typeAAAA   uint16 = 28
	typeDS     uint16 = 43
	typeRRSIG  uint16 = 46
	typeNSEC   uint16 = 47
	typeDNSKEY uint16 = 48

	classIN uint16 = 1
)

type rootServer struct {
	Name string
	IPv4 string
	IPv6 string
}

var roots = []rootServer{
	{"a.root-servers.net.", "198.41.0.4", "2001:503:ba3e::2:30"},
	{"b.root-servers.net.", "170.247.170.2", "2801:1b8:10::b"},
	{"c.root-servers.net.", "192.33.4.12", "2001:500:2::c"},
	{"d.root-servers.net.", "199.7.91.13", "2001:500:2d::d"},
	{"e.root-servers.net.", "192.203.230.10", "2001:500:a8::e"},
	{"f.root-servers.net.", "192.5.5.241", "2001:500:2f::f"},
	{"g.root-servers.net.", "192.112.36.4", "2001:500:12::d0d"},
	{"h.root-servers.net.", "198.97.190.53", "2001:500:1::53"},
	{"i.root-servers.net.", "192.36.148.17", "2001:7fe::53"},
	{"j.root-servers.net.", "192.58.128.30", "2001:503:c27::2:30"},
	{"k.root-servers.net.", "193.0.14.129", "2001:7fd::1"},
	{"l.root-servers.net.", "199.7.83.42", "2001:500:9f::42"},
	{"m.root-servers.net.", "202.12.27.33", "2001:dc3::35"},
}

type rr struct {
	Name string
	Type uint16
	TTL  uint32
	Data string
}

type response struct {
	Server     rootServer
	Address    string
	RCode      int
	Truncated  bool
	Answers    []rr
	Authority  []rr
	Additional []rr
	Duration   time.Duration
	Err        error
}

type target struct {
	Name  string
	TLD   string
	IsTLD bool
}

func main() {
	timeout := 3 * time.Second
	ipVersion := "4"
	showAll := false
	short := false
	verbosity := "summary"
	showHelp := false
	flag.BoolVar(&showHelp, "help", showHelp, "show help")
	flag.BoolVar(&showHelp, "h", showHelp, "alias for -help")
	flag.DurationVar(&timeout, "timeout", timeout, "per-query timeout")
	flag.DurationVar(&timeout, "t", timeout, "alias for -timeout")
	flag.StringVar(&ipVersion, "ip", ipVersion, "root server address family: 4 or 6")
	flag.StringVar(&ipVersion, "i", ipVersion, "alias for -ip")
	flag.BoolVar(&showAll, "all", showAll, "show every root server response instead of a consensus summary")
	flag.BoolVar(&showAll, "a", showAll, "alias for -all")
	flag.BoolVar(&short, "short", short, "short output: show only records returned by the root")
	flag.BoolVar(&short, "s", short, "alias for -short")
	flag.StringVar(&verbosity, "verbosity", verbosity, "output verbosity: short, summary, or all")
	flag.StringVar(&verbosity, "v", verbosity, "alias for -verbosity")
	flag.Usage = func() {
		fmt.Fprintf(flag.CommandLine.Output(), "Usage: rootcheck [flags] <domain-or-tld>\n\n")
		fmt.Fprintf(flag.CommandLine.Output(), "Queries root servers, then parent registry servers for domain NS delegation.\n\n")
		flag.PrintDefaults()
	}
	if err := flag.CommandLine.Parse(normalizeFlagArgs(os.Args[1:])); err != nil {
		os.Exit(2)
	}

	if showHelp {
		flag.Usage()
		return
	}
	if flag.NArg() != 1 {
		flag.Usage()
		os.Exit(2)
	}
	if ipVersion != "4" && ipVersion != "6" {
		fatalf("-ip must be 4 or 6")
	}
	outputMode := verbosity
	if short {
		outputMode = "short"
	}
	if showAll {
		outputMode = "all"
	}
	if outputMode != "short" && outputMode != "summary" && outputMode != "all" {
		fatalf("-verbosity must be short, summary, or all")
	}

	target, err := targetFromInput(flag.Arg(0))
	if err != nil {
		fatalf("%v", err)
	}

	rootResults := queryRoots(target.TLD, ipVersion, timeout)
	parentResults := []response(nil)
	if !target.IsTLD && outputMode != "short" {
		parentResults = queryParentServers(target.Name, rootResults, ipVersion, timeout)
	}
	switch outputMode {
	case "short":
		printShort(rootResults)
	case "all":
		printAll(target, rootResults, parentResults)
	default:
		printSummary(target, rootResults, parentResults)
	}
}

func normalizeFlagArgs(args []string) []string {
	flags := []string{}
	positionals := []string{}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "-h" || arg == "--help":
			flags = append(flags, "-help")
		case arg == "-a" || arg == "-all" || arg == "--all":
			flags = append(flags, "-all")
		case arg == "-s" || arg == "-short" || arg == "--short":
			flags = append(flags, "-short")
		case arg == "-i" || arg == "-ip" || arg == "--ip":
			flags = append(flags, "-ip")
			if i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
		case arg == "-t" || arg == "-timeout" || arg == "--timeout":
			flags = append(flags, "-timeout")
			if i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
		case arg == "-v" || arg == "-verbosity" || arg == "--verbosity":
			flags = append(flags, "-verbosity")
			if i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
		case strings.HasPrefix(arg, "-i=") || strings.HasPrefix(arg, "-ip=") || strings.HasPrefix(arg, "--ip="):
			flags = append(flags, "-ip="+flagValue(arg))
		case strings.HasPrefix(arg, "-t=") || strings.HasPrefix(arg, "-timeout=") || strings.HasPrefix(arg, "--timeout="):
			flags = append(flags, "-timeout="+flagValue(arg))
		case strings.HasPrefix(arg, "-v=") || strings.HasPrefix(arg, "-verbosity=") || strings.HasPrefix(arg, "--verbosity="):
			flags = append(flags, "-verbosity="+flagValue(arg))
		default:
			positionals = append(positionals, arg)
		}
	}
	return append(flags, positionals...)
}

func flagValue(arg string) string {
	if _, value, ok := strings.Cut(arg, "="); ok {
		return value
	}
	return ""
}

func tldFromInput(input string) (string, error) {
	target, err := targetFromInput(input)
	if err != nil {
		return "", err
	}
	return target.TLD, nil
}

func targetFromInput(input string) (target, error) {
	name := strings.TrimSpace(input)
	name = strings.TrimPrefix(name, "http://")
	name = strings.TrimPrefix(name, "https://")
	if i := strings.IndexAny(name, "/?#"); i >= 0 {
		name = name[:i]
	}
	name = strings.TrimSuffix(name, ".")
	name = strings.TrimSpace(name)
	if name == "" {
		return target{}, errors.New("empty domain")
	}
	name = strings.ToLower(name)
	parts := strings.Split(name, ".")
	tld := strings.ToLower(parts[len(parts)-1])
	if tld == "" {
		return target{}, fmt.Errorf("invalid domain %q", input)
	}
	for _, label := range parts {
		if label == "" {
			return target{}, fmt.Errorf("invalid domain %q", input)
		}
		if len(label) > 63 {
			return target{}, fmt.Errorf("label %q is longer than 63 octets", label)
		}
		if err := validateASCIILabel(label); err != nil {
			return target{}, err
		}
	}
	return target{Name: name + ".", TLD: tld + ".", IsTLD: len(parts) == 1}, nil
}

func validateASCIILabel(label string) error {
	for _, r := range label {
		if r < 'a' || r > 'z' {
			if r < '0' || r > '9' {
				if r != '-' {
					return fmt.Errorf("label %q is not ASCII DNS; pass IDNs in punycode, for example xn--...", label)
				}
			}
		}
	}
	return nil
}

func queryRoots(tld, ipVersion string, timeout time.Duration) []response {
	results := make([]response, 0, len(roots))
	for _, root := range roots {
		address := root.IPv4
		if ipVersion == "6" {
			address = root.IPv6
		}
		res, err := queryRoot(root, address, tld, timeout)
		if err != nil {
			res = response{Server: root, Address: address, Err: err}
		}
		results = append(results, res)
	}
	return results
}

func queryParentServers(qname string, rootResults []response, ipVersion string, timeout time.Duration) []response {
	delegates := parentDelegates(rootResults, ipVersion)
	results := make([]response, 0, len(delegates))
	for _, delegate := range delegates {
		res, err := queryRoot(delegate, delegate.IPv4, qname, timeout)
		if err != nil {
			res = response{Server: delegate, Address: delegate.IPv4, Err: err}
		}
		results = append(results, res)
	}
	return results
}

func parentDelegates(results []response, ipVersion string) []rootServer {
	nsByName := map[string]rr{}
	addresses := map[string]string{}
	for _, rec := range consensusRecords(results, typeNS) {
		nsByName[strings.ToLower(rec.Data)] = rec
	}
	wantType := typeA
	if ipVersion == "6" {
		wantType = typeAAAA
	}
	for _, rec := range consensusGlue(results) {
		if rec.Type == wantType {
			addresses[strings.ToLower(rec.Name)] = rec.Data
		}
	}

	names := make([]string, 0, len(nsByName))
	for name := range nsByName {
		if _, ok := addresses[name]; ok {
			names = append(names, name)
		}
	}
	sort.Strings(names)

	delegates := make([]rootServer, 0, len(names))
	for _, name := range names {
		address := addresses[name]
		delegates = append(delegates, rootServer{Name: nsByName[name].Data, IPv4: address, IPv6: address})
	}
	return delegates
}

func queryRoot(root rootServer, address, qname string, timeout time.Duration) (response, error) {
	start := time.Now()
	msg, id, err := buildQuery(qname, typeNS)
	if err != nil {
		return response{}, err
	}
	packet, err := exchangeUDP(address, msg, timeout)
	if err != nil {
		return response{}, err
	}
	res, err := parseResponse(packet, id)
	if err != nil {
		return response{}, err
	}
	res.Server = root
	res.Address = address
	res.Duration = time.Since(start)
	return res, nil
}

func buildQuery(qname string, qtype uint16) ([]byte, uint16, error) {
	var idBytes [2]byte
	if _, err := io.ReadFull(rand.Reader, idBytes[:]); err != nil {
		return nil, 0, err
	}
	id := binary.BigEndian.Uint16(idBytes[:])
	buf := new(bytes.Buffer)
	write16(buf, id)
	write16(buf, 0) // RD=0: ask the root server itself.
	write16(buf, 1)
	write16(buf, 0)
	write16(buf, 0)
	write16(buf, 0)
	for _, label := range strings.Split(qname, ".") {
		if label == "" {
			continue
		}
		if len(label) > 63 {
			return nil, 0, fmt.Errorf("label %q is longer than 63 octets", label)
		}
		buf.WriteByte(byte(len(label)))
		buf.WriteString(label)
	}
	buf.WriteByte(0)
	write16(buf, qtype)
	write16(buf, classIN)
	return buf.Bytes(), id, nil
}

func exchangeUDP(address string, msg []byte, timeout time.Duration) ([]byte, error) {
	conn, err := net.DialTimeout("udp", net.JoinHostPort(address, "53"), timeout)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(msg); err != nil {
		return nil, err
	}
	packet := make([]byte, 4096)
	n, err := conn.Read(packet)
	if err != nil {
		return nil, err
	}
	return packet[:n], nil
}

func parseResponse(packet []byte, wantID uint16) (response, error) {
	if len(packet) < 12 {
		return response{}, errors.New("short DNS response")
	}
	id := binary.BigEndian.Uint16(packet[0:2])
	if id != wantID {
		return response{}, fmt.Errorf("response ID mismatch: got %d, want %d", id, wantID)
	}
	flags := binary.BigEndian.Uint16(packet[2:4])
	qd := int(binary.BigEndian.Uint16(packet[4:6]))
	an := int(binary.BigEndian.Uint16(packet[6:8]))
	ns := int(binary.BigEndian.Uint16(packet[8:10]))
	ar := int(binary.BigEndian.Uint16(packet[10:12]))

	off := 12
	var err error
	for i := 0; i < qd; i++ {
		_, off, err = readName(packet, off)
		if err != nil {
			return response{}, err
		}
		off += 4
		if off > len(packet) {
			return response{}, errors.New("short DNS question")
		}
	}

	res := response{
		RCode:     int(flags & 0x000f),
		Truncated: flags&0x0200 != 0,
	}
	if res.Answers, off, err = readRRs(packet, off, an); err != nil {
		return response{}, err
	}
	if res.Authority, off, err = readRRs(packet, off, ns); err != nil {
		return response{}, err
	}
	if res.Additional, off, err = readRRs(packet, off, ar); err != nil {
		return response{}, err
	}
	return res, nil
}

func readRRs(packet []byte, off, count int) ([]rr, int, error) {
	records := make([]rr, 0, count)
	for i := 0; i < count; i++ {
		rec, next, err := readRR(packet, off)
		if err != nil {
			return nil, off, err
		}
		records = append(records, rec)
		off = next
	}
	return records, off, nil
}

func readRR(packet []byte, off int) (rr, int, error) {
	name, off, err := readName(packet, off)
	if err != nil {
		return rr{}, off, err
	}
	if off+10 > len(packet) {
		return rr{}, off, errors.New("short resource record")
	}
	qtype := binary.BigEndian.Uint16(packet[off : off+2])
	ttl := binary.BigEndian.Uint32(packet[off+4 : off+8])
	rdlen := int(binary.BigEndian.Uint16(packet[off+8 : off+10]))
	off += 10
	if off+rdlen > len(packet) {
		return rr{}, off, errors.New("short RDATA")
	}
	rdata := packet[off : off+rdlen]
	data := formatRData(packet, off, rdata, qtype)
	return rr{Name: name, Type: qtype, TTL: ttl, Data: data}, off + rdlen, nil
}

func readName(packet []byte, off int) (string, int, error) {
	labels := []string{}
	next := off
	jumped := false
	seen := 0
	for {
		if off >= len(packet) {
			return "", next, errors.New("name exceeds packet")
		}
		if seen > len(packet) {
			return "", next, errors.New("compression pointer loop")
		}
		seen++
		length := int(packet[off])
		if length == 0 {
			off++
			if !jumped {
				next = off
			}
			if len(labels) == 0 {
				return ".", next, nil
			}
			return strings.Join(labels, ".") + ".", next, nil
		}
		switch length & 0xc0 {
		case 0x00:
			off++
			if off+length > len(packet) {
				return "", next, errors.New("short DNS label")
			}
			labels = append(labels, string(packet[off:off+length]))
			off += length
			if !jumped {
				next = off
			}
		case 0xc0:
			if off+1 >= len(packet) {
				return "", next, errors.New("short compression pointer")
			}
			ptr := int(binary.BigEndian.Uint16(packet[off:off+2]) & 0x3fff)
			if !jumped {
				next = off + 2
				jumped = true
			}
			off = ptr
		case 0x40, 0x80:
			return "", next, fmt.Errorf("unsupported DNS label type 0x%x", length&0xc0)
		}
	}
}

func formatRData(packet []byte, rdataOff int, rdata []byte, qtype uint16) string {
	switch qtype {
	case typeA:
		if len(rdata) == net.IPv4len {
			return net.IP(rdata).String()
		}
	case typeAAAA:
		if len(rdata) == net.IPv6len {
			return net.IP(rdata).String()
		}
	case typeNS, typeCNAME:
		name, _, err := readName(packet, rdataOff)
		if err == nil {
			return name
		}
	case typeDS:
		if len(rdata) >= 4 {
			keyTag := binary.BigEndian.Uint16(rdata[0:2])
			algorithm := rdata[2]
			digestType := rdata[3]
			return fmt.Sprintf("keytag=%d alg=%d digest_type=%d digest=%X", keyTag, algorithm, digestType, rdata[4:])
		}
	case typeSOA:
		mname, off, err := readName(packet, rdataOff)
		if err != nil {
			break
		}
		rname, off, err := readName(packet, off)
		if err != nil {
			break
		}
		if off+20 <= len(packet) {
			serial := binary.BigEndian.Uint32(packet[off : off+4])
			return fmt.Sprintf("%s %s serial=%d", mname, rname, serial)
		}
	case typeTXT:
		parts := []string{}
		for i := 0; i < len(rdata); {
			l := int(rdata[i])
			i++
			if i+l > len(rdata) {
				break
			}
			parts = append(parts, string(rdata[i:i+l]))
			i += l
		}
		return strings.Join(parts, " ")
	case typeRRSIG, typeNSEC, typeDNSKEY:
		return fmt.Sprintf("%d bytes", len(rdata))
	}
	return fmt.Sprintf("%X", rdata)
}

func printSummary(target target, rootResults, parentResults []response) {
	fmt.Printf("rootcheck %s\n\n", target.Name)
	alive := 0
	for _, res := range rootResults {
		if res.Err == nil {
			alive++
		}
	}
	fmt.Printf("queried %d root servers for %s, %d responded\n\n", len(rootResults), target.TLD, alive)

	rootNSRecords := consensusRecords(rootResults, typeNS)
	rootGlueRecords := consensusGlue(rootResults)
	if len(rootNSRecords) == 0 {
		fmt.Println("No TLD NS delegation records found in root responses.")
	} else {
		fmt.Println("TLD NS delegation from root:")
		for _, rec := range rootNSRecords {
			fmt.Printf("  %s  %d  IN  NS  %s\n", rec.Name, rec.TTL, rec.Data)
		}
	}

	rootDSRecords := consensusRecords(rootResults, typeDS)
	if len(rootDSRecords) > 0 {
		fmt.Println("\nTLD DS records from root:")
		for _, rec := range rootDSRecords {
			fmt.Printf("  %s  %d  IN  DS  %s\n", rec.Name, rec.TTL, rec.Data)
		}
	}

	if len(rootGlueRecords) > 0 {
		fmt.Println("\nTLD glue from root additional section:")
		for _, rec := range rootGlueRecords {
			fmt.Printf("  %s  %d  IN  %s  %s\n", rec.Name, rec.TTL, typeName(rec.Type), rec.Data)
		}
	}

	if !target.IsTLD {
		printDomainSummary(target, parentResults)
	}

	fmt.Println("\nRoot server status:")
	for _, res := range rootResults {
		if res.Err != nil {
			fmt.Printf("  %-20s %-39s error: %v\n", res.Server.Name, res.Address, res.Err)
			continue
		}
		fmt.Printf("  %-20s %-39s rcode=%s authority=%d additional=%d %s\n",
			res.Server.Name, res.Address, rcodeName(res.RCode), len(res.Authority), len(res.Additional), res.Duration.Round(time.Millisecond))
	}
}

func printDomainSummary(target target, parentResults []response) {
	alive := 0
	for _, res := range parentResults {
		if res.Err == nil {
			alive++
		}
	}
	fmt.Printf("\nqueried %d %s parent servers for %s, %d responded\n\n", len(parentResults), target.TLD, target.Name, alive)

	nsRecords := consensusRecords(parentResults, typeNS)
	if len(nsRecords) == 0 {
		fmt.Println("No domain NS delegation records found in parent responses.")
	} else {
		fmt.Println("Domain NS delegation from parent:")
		for _, rec := range nsRecords {
			fmt.Printf("  %s  %d  IN  NS  %s\n", rec.Name, rec.TTL, rec.Data)
		}
	}

	dsRecords := consensusRecords(parentResults, typeDS)
	if len(dsRecords) > 0 {
		fmt.Println("\nDomain DS records from parent:")
		for _, rec := range dsRecords {
			fmt.Printf("  %s  %d  IN  DS  %s\n", rec.Name, rec.TTL, rec.Data)
		}
	}

	glueRecords := consensusGlue(parentResults)
	if len(glueRecords) > 0 {
		fmt.Println("\nDomain glue from parent additional section:")
		for _, rec := range glueRecords {
			fmt.Printf("  %s  %d  IN  %s  %s\n", rec.Name, rec.TTL, typeName(rec.Type), rec.Data)
		}
	}

	fmt.Println("\nParent server status:")
	for _, res := range parentResults {
		if res.Err != nil {
			fmt.Printf("  %-20s %-39s error: %v\n", res.Server.Name, res.Address, res.Err)
			continue
		}
		fmt.Printf("  %-20s %-39s rcode=%s authority=%d additional=%d %s\n",
			res.Server.Name, res.Address, rcodeName(res.RCode), len(res.Authority), len(res.Additional), res.Duration.Round(time.Millisecond))
	}
}

func printShort(rootResults []response) {
	printRecords(consensusRecords(rootResults, typeNS))
	printRecords(consensusRecords(rootResults, typeDS))
	printRecords(consensusGlue(rootResults))
}

func printRecords(records []rr) {
	for _, rec := range records {
		fmt.Printf("%s  %d  IN  %s  %s\n", rec.Name, rec.TTL, typeName(rec.Type), rec.Data)
	}
}

func printAll(target target, rootResults, parentResults []response) {
	fmt.Printf("rootcheck %s\n", target.Name)
	printAllResponses("root responses", rootResults)
	if !target.IsTLD {
		printAllResponses("parent responses", parentResults)
	}
}

func printAllResponses(title string, results []response) {
	fmt.Printf("\n%s\n", title)
	for _, res := range results {
		fmt.Printf("\n%s (%s)\n", res.Server.Name, res.Address)
		if res.Err != nil {
			fmt.Printf("  error: %v\n", res.Err)
			continue
		}
		fmt.Printf("  rcode=%s truncated=%v duration=%s\n", rcodeName(res.RCode), res.Truncated, res.Duration.Round(time.Millisecond))
		printSection("answer", res.Answers)
		printSection("authority", res.Authority)
		printSection("additional", res.Additional)
	}
}

func printSection(name string, records []rr) {
	fmt.Printf("  %s:\n", name)
	if len(records) == 0 {
		fmt.Println("    (none)")
		return
	}
	for _, rec := range records {
		fmt.Printf("    %s  %d  IN  %s  %s\n", rec.Name, rec.TTL, typeName(rec.Type), rec.Data)
	}
}

func consensusRecords(results []response, qtype uint16) []rr {
	seen := map[string]rr{}
	for _, res := range results {
		if res.Err != nil {
			continue
		}
		for _, rec := range append(res.Answers, res.Authority...) {
			if rec.Type != qtype {
				continue
			}
			seen[recordKey(rec)] = rec
		}
	}
	return sortedRecords(seen)
}

func consensusGlue(results []response) []rr {
	seen := map[string]rr{}
	for _, res := range results {
		if res.Err != nil {
			continue
		}
		for _, rec := range res.Additional {
			if rec.Type == typeA || rec.Type == typeAAAA {
				seen[recordKey(rec)] = rec
			}
		}
	}
	return sortedRecords(seen)
}

func sortedRecords(seen map[string]rr) []rr {
	records := make([]rr, 0, len(seen))
	for _, rec := range seen {
		records = append(records, rec)
	}
	sort.Slice(records, func(i, j int) bool {
		if records[i].Name != records[j].Name {
			return records[i].Name < records[j].Name
		}
		if records[i].Type != records[j].Type {
			return records[i].Type < records[j].Type
		}
		return records[i].Data < records[j].Data
	})
	return records
}

func recordKey(rec rr) string {
	return fmt.Sprintf("%s/%d/%s", rec.Name, rec.Type, rec.Data)
}

func typeName(t uint16) string {
	switch t {
	case typeA:
		return "A"
	case typeNS:
		return "NS"
	case typeCNAME:
		return "CNAME"
	case typeSOA:
		return "SOA"
	case typeTXT:
		return "TXT"
	case typeAAAA:
		return "AAAA"
	case typeDS:
		return "DS"
	case typeRRSIG:
		return "RRSIG"
	case typeNSEC:
		return "NSEC"
	case typeDNSKEY:
		return "DNSKEY"
	default:
		return fmt.Sprintf("TYPE%d", t)
	}
}

func rcodeName(rcode int) string {
	switch rcode {
	case 0:
		return "NOERROR"
	case 1:
		return "FORMERR"
	case 2:
		return "SERVFAIL"
	case 3:
		return "NXDOMAIN"
	case 4:
		return "NOTIMP"
	case 5:
		return "REFUSED"
	default:
		return fmt.Sprintf("RCODE%d", rcode)
	}
}

func write16(buf *bytes.Buffer, n uint16) {
	_ = binary.Write(buf, binary.BigEndian, n)
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "rootcheck: "+format+"\n", args...)
	os.Exit(1)
}
