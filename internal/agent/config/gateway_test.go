package config

import "testing"

const idMembers = `,"agent_id":"eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee","cert_file":"/etc/a.crt","ca_bundle":"/etc/ca.crt"`

func TestParseGateway(t *testing.T) {
	good := doc(idMembers + `,"gateway":{"address":"127.0.0.1:8443","server_name":"gateway.lab.test","server_ca":"/etc/server-ca.crt"}`)
	l, err := Parse([]byte(good))
	if err != nil || l.Gateway == nil || l.Gateway.Address != "127.0.0.1:8443" || l.Gateway.ServerName != "gateway.lab.test" {
		t.Fatalf("%v %+v", err, l)
	}
	if _, err := Parse([]byte(doc(idMembers + `,"gateway":{"address":"[::1]:8443","server_name":"::1","server_ca":"/etc/server-ca.crt"}`))); err != nil {
		t.Fatalf("IPv6: %v", err)
	}
	l, err = Parse([]byte(doc("")))
	if err != nil || l.Gateway != nil {
		t.Fatalf("no gateway is valid (the agent idles): %v", err)
	}
	bad := map[string]string{
		"no certificate":  doc(`,"agent_id":"eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee","gateway":{"address":"127.0.0.1:8443","server_name":"g","server_ca":"/e/ca"}`),
		"no port":         doc(idMembers + `,"gateway":{"address":"127.0.0.1","server_name":"g","server_ca":"/e/ca"}`),
		"port zero":       doc(idMembers + `,"gateway":{"address":"127.0.0.1:0","server_name":"g","server_ca":"/e/ca"}`),
		"port too big":    doc(idMembers + `,"gateway":{"address":"h:70000","server_name":"g","server_ca":"/e/ca"}`),
		"empty host":      doc(idMembers + `,"gateway":{"address":":8443","server_name":"g","server_ca":"/e/ca"}`),
		"url":             doc(idMembers + `,"gateway":{"address":"https://h:8443","server_name":"g","server_ca":"/e/ca"}`),
		"no server name":  doc(idMembers + `,"gateway":{"address":"h:8443","server_name":"","server_ca":"/e/ca"}`),
		"wildcard name":   doc(idMembers + `,"gateway":{"address":"h:8443","server_name":"*.lab.test","server_ca":"/e/ca"}`),
		"relative ca":     doc(idMembers + `,"gateway":{"address":"h:8443","server_name":"g","server_ca":"ca.crt"}`),
		"no ca":           doc(idMembers + `,"gateway":{"address":"h:8443","server_name":"g"}`),
		"insecure option": doc(idMembers + `,"gateway":{"address":"h:8443","server_name":"g","server_ca":"/e/ca","insecure":true}`),
		"skip verify":     doc(idMembers + `,"gateway":{"address":"h:8443","server_name":"g","server_ca":"/e/ca","insecure_skip_verify":true}`),
	}
	for n, d := range bad {
		if _, err := Parse([]byte(d)); err == nil {
			t.Errorf("%s: accepted", n)
		}
	}
}
