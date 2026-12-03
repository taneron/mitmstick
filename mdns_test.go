package main

import (
	"net/netip"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

func mdnsQuery(t *testing.T, id uint16, name string, typ dnsmessage.Type, class dnsmessage.Class) []byte {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id})
	b.StartQuestions()
	if err := b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(name), Type: typ, Class: class}); err != nil {
		t.Fatal(err)
	}
	q, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return q
}

func TestMDNSName(t *testing.T) {
	for in, want := range map[string]string{"mitmstick": "mitmstick.local.", "Lab.local": "lab.local.", "x.local.": "x.local."} {
		n, ok := mdnsName(in)
		if !ok || n.String() != want {
			t.Errorf("mdnsName(%q) = %q, %v; want %q", in, n, ok, want)
		}
	}
	for _, in := range []string{"", "off", "-", ".local"} {
		if _, ok := mdnsName(in); ok {
			t.Errorf("mdnsName(%q) should disable", in)
		}
	}
}

func TestMDNSAnswer(t *testing.T) {
	name, _ := mdnsName("mitmstick")
	ip := netip.MustParseAddr("192.168.4.1")

	check := func(resp []byte, wantID uint16, wantQuestions int) {
		t.Helper()
		var p dnsmessage.Parser
		h, err := p.Start(resp)
		if err != nil || !h.Response || !h.Authoritative || h.ID != wantID {
			t.Fatalf("header %+v, %v", h, err)
		}
		qs, _ := p.AllQuestions()
		if len(qs) != wantQuestions {
			t.Fatalf("%d questions echoed, want %d", len(qs), wantQuestions)
		}
		ans, err := p.AllAnswers()
		if err != nil || len(ans) != 1 {
			t.Fatalf("answers %v, %v", ans, err)
		}
		a, ok := ans[0].Body.(*dnsmessage.AResource)
		if !ok || netip.AddrFrom4(a.A) != ip {
			t.Fatalf("answer %v", ans[0])
		}
	}

	// Ordinary multicast query from another responder (port 5353): multicast reply, ID 0.
	resp, uni := mdnsAnswer(mdnsQuery(t, 7, "MitmStick.local.", dnsmessage.TypeA, dnsmessage.ClassINET), name, ip, 5353)
	if resp == nil || uni {
		t.Fatalf("multicast query: resp=%v unicast=%v", resp != nil, uni)
	}
	check(resp, 0, 0)

	// QU bit: unicast reply.
	if _, uni := mdnsAnswer(mdnsQuery(t, 0, "mitmstick.local.", dnsmessage.TypeA, dnsmessage.ClassINET|0x8000), name, ip, 5353); !uni {
		t.Fatal("QU query should get a unicast reply")
	}

	// Legacy one-shot query (e.g. `dig -p 5353 @224.0.0.251`): unicast, ID and question echoed.
	resp, uni = mdnsAnswer(mdnsQuery(t, 4242, "mitmstick.local.", dnsmessage.TypeA, dnsmessage.ClassINET), name, ip, 40000)
	if !uni {
		t.Fatal("legacy query should get a unicast reply")
	}
	check(resp, 4242, 1)

	// Not ours, or not an A query: no reply.
	for _, q := range [][]byte{
		mdnsQuery(t, 0, "other.local.", dnsmessage.TypeA, dnsmessage.ClassINET),
		mdnsQuery(t, 0, "mitmstick.local.", dnsmessage.TypeAAAA, dnsmessage.ClassINET),
	} {
		if resp, _ := mdnsAnswer(q, name, ip, 5353); resp != nil {
			t.Fatal("answered a query that isn't ours")
		}
	}
}
