#!/bin/bash
TARGET=""
OUTPUT_DIR="./output"
XML_FILE="$OUTPUT_DIR/result.xml"
BINARY="./scanner"

init() {
    TARGET="$1"
    mkdir -p "$OUTPUT_DIR"
    if [ -z "$TARGET" ]; then
        echo "ERREUR: IP cible manquante"
        exit 1
    fi
}

run_nmap() {
    local opts="$1"
    local desc="$2"
    echo "DEBUT:$desc"
    nmap $opts -oX "$XML_FILE" "$TARGET" 2>&1
    echo "FIN:$desc"
    if [ -f "$BINARY" ]; then
        "$BINARY" "$XML_FILE"
    fi
}

ping_scan()        { run_nmap "-sn" "Ping Scan"; }
quick_scan()       { run_nmap "-F" "Scan Rapide"; }
top100()           { run_nmap "--top-ports 100" "Top 100 Ports"; }
top1000()          { run_nmap "--top-ports 1000" "Top 1000 Ports"; }
full_scan()        { run_nmap "-p-" "Scan Complet Tous Ports"; }
syn_scan()         { run_nmap "-sS" "Scan SYN Stealth"; }
tcp_connect()      { run_nmap "-sT" "Scan TCP Connect"; }
udp_scan()         { run_nmap "-sU --top-ports 100" "Scan UDP"; }
version_detect()   { run_nmap "-sV" "Detection Version"; }
os_detect()        { run_nmap "-O" "Detection OS"; }
default_scripts()  { run_nmap "-sC" "Scripts Defaut"; }
aggressive()       { run_nmap "-A" "Scan Agressif (OS+Version+Scripts+Traceroute)"; }
vuln_scan()        { run_nmap "--script vuln" "Scan Vulnerabilites"; }
firewall_scan()    { run_nmap "-sA" "Scan ACK (Detection Firewall)"; }
fin_scan()         { run_nmap "-sF" "Scan FIN"; }
null_scan()        { run_nmap "-sN" "Scan NULL"; }
xmas_scan()        { run_nmap "-sX" "Scan Xmas"; }
window_scan()      { run_nmap "-sW" "Scan Window"; }
maimon_scan()      { run_nmap "-sM" "Scan Maimon"; }
ip_proto_scan()    { run_nmap "-sO" "Scan Protocoles IP"; }
sctp_init()        { run_nmap "-sY" "Scan SCTP INIT"; }
sctp_cookie()      { run_nmap "-sZ" "Scan SCTP COOKIE-ECHO"; }
frag_scan()        { run_nmap "-f -sS" "Scan Fragmente"; }
decoy_scan()       { run_nmap "-D RND:5 -sS" "Scan avec Leurres"; }
source_port()      { run_nmap "--source-port 53 -sS" "Scan Port Source 53"; }
traceroute()       { run_nmap "--traceroute" "Traceroute"; }
ipv6_scan()        { run_nmap "-6" "Scan IPv6"; }
timing_t1()        { run_nmap "-sS -T1" "Scan Timing Sneaky T1"; }
timing_t2()        { run_nmap "-Pn -sS -T2" "Scan Timing Lent T2 (reseau instable)"; }
timing_t3()        { run_nmap "-sS -T3" "Scan Timing Normal T3"; }
timing_t4()        { run_nmap "-sS -T4" "Scan Timing Agressif T4"; }
timing_t5()        { run_nmap "-sS -T5" "Scan Timing Insane T5"; }
min_rate()         { run_nmap "--min-rate 1000 -sS" "Scan Debit Minimum 1000"; }
max_rate()         { run_nmap "--max-rate 300 -sS" "Scan Debit Maximum 300"; }
slow_scan()        { run_nmap "-Pn --max-retries 5 --scan-delay 500ms -sV" "Scan Reseau Instable"; }
no_ping()          { run_nmap "-Pn -sS" "Scan Sans Ping"; }
arp_ping()         { run_nmap "-PR" "ARP Ping Scan"; }
icmp_ping()        { run_nmap "-PE" "ICMP Echo Ping"; }
tcp_syn_ping()     { run_nmap "-PS80,443" "TCP SYN Ping"; }
tcp_ack_ping()     { run_nmap "-PA80" "TCP ACK Ping"; }
udp_ping()         { run_nmap "-PU53" "UDP Ping"; }
script_auth()      { run_nmap "--script auth" "Scripts Auth"; }
script_brute()     { run_nmap "--script brute" "Scripts Brute Force"; }
script_discovery() { run_nmap "--script discovery" "Scripts Discovery"; }
script_safe()      { run_nmap "--script safe" "Scripts Safe"; }
script_malware()   { run_nmap "--script malware" "Scripts Malware Detection"; }
script_http()      { run_nmap "--script http-* -p 80,443,8080" "Scripts HTTP"; }
script_smb()       { run_nmap "--script smb-* -p 445,139" "Scripts SMB"; }
script_ssh()       { run_nmap "--script ssh-* -p 22" "Scripts SSH"; }
script_ftp()       { run_nmap "--script ftp-* -p 21" "Scripts FTP"; }
script_dns()       { run_nmap "--script dns-* -p 53" "Scripts DNS"; }
script_nfs()       {run_nmap  "--script nfs-* -p 2049" "Scripts NFS";}
script_snmp()      { run_nmap "--script snmp-* -p 161" "Scripts SNMP"; }
script_smtp()      { run_nmap "--script smtp-* -p 25,465,587" "Scripts SMTP"; }
os_version_full()  { run_nmap "-O -sV --version-intensity 9" "OS et Version Intensite Max"; }
full_advanced()    { run_nmap "-p- -sV -sC -O -T4 --open" "Scan Complet Avance"; }

telnet_scan() {
    echo "DEBUT:Analyse Telnet Port 23"
    nmap -p 23 -sV --script telnet-ntlm-info,telnet-encryption -oX "$XML_FILE" "$TARGET" 2>&1
    echo "FIN:Analyse Telnet Port 23"
    if [ -f "$BINARY" ]; then
        "$BINARY" "$XML_FILE" telnet
    fi
}

port_specific() {
    local port="$1"
    run_nmap "-p $port -sV -sC" "Scan Port $port"
}

init "$1"
CMD="$2"
EXTRA="$3"

case "$CMD" in
    ping_scan)        ping_scan ;;
    quick_scan)       quick_scan ;;
    top100)           top100 ;;
    top1000)          top1000 ;;
    full_scan)        full_scan ;;
    syn_scan)         syn_scan ;;
    tcp_connect)      tcp_connect ;;
    udp_scan)         udp_scan ;;
    version_detect)   version_detect ;;
    os_detect)        os_detect ;;
    default_scripts)  default_scripts ;;
    aggressive)       aggressive ;;
    vuln_scan)        vuln_scan ;;
    firewall_scan)    firewall_scan ;;
    fin_scan)         fin_scan ;;
    null_scan)        null_scan ;;
    xmas_scan)        xmas_scan ;;
    window_scan)      window_scan ;;
    maimon_scan)      maimon_scan ;;
    ip_proto_scan)    ip_proto_scan ;;
    sctp_init)        sctp_init ;;
    sctp_cookie)      sctp_cookie ;;
    frag_scan)        frag_scan ;;
    decoy_scan)       decoy_scan ;;
    source_port)      source_port ;;
    traceroute)       traceroute ;;
    ipv6_scan)        ipv6_scan ;;
    timing_t1)        timing_t1 ;;
    timing_t2)        timing_t2 ;;
    timing_t3)        timing_t3 ;;
    slow_scan)        slow_scan ;;
    timing_t4)        timing_t4 ;;
    timing_t5)        timing_t5 ;;
    min_rate)         min_rate ;;
    max_rate)         max_rate ;;
    no_ping)          no_ping ;;
    arp_ping)         arp_ping ;;
    icmp_ping)        icmp_ping ;;
    tcp_syn_ping)     tcp_syn_ping ;;
    tcp_ack_ping)     tcp_ack_ping ;;
    udp_ping)         udp_ping ;;
    script_auth)      script_auth ;;
    script_brute)     script_brute ;;
    script_discovery) script_discovery ;;
    script_safe)      script_safe ;;
    script_malware)   script_malware ;;
    script_http)      script_http ;;
    script_smb)       script_smb ;;
    script_ssh)       script_ssh ;;
    script_ftp)       script_ftp ;;
    script_dns)       script_dns ;;
    script_snmp)      script_snmp ;;
    script_smtp)      script_smtp ;;
    os_version_full)  os_version_full ;;
    full_advanced)    full_advanced ;;
    telnet_scan)      telnet_scan ;;
    port_specific)    port_specific "$EXTRA" ;;
    *)
        echo "ERREUR: Commande inconnue: $CMD"
        exit 1
        ;;
esac
