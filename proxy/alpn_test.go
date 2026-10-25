package proxy

import (
	"crypto/tls"
	"slices"
	"testing"
)

func TestNegotiateALPN_Preference(t *testing.T) {
	tests := []struct {
		name       string
		offered    []string
		preference []string
		want       []string
	}{
		{"server order wins", []string{"h2", "http/1.1"}, []string{"http/1.1", "h2"}, []string{"http/1.1"}},
		{"client order ignored", []string{"http/1.1", "h2"}, []string{"h2", "http/1.1"}, []string{"h2"}},
		{"only mutual protocol", []string{"h2", "spdy/3"}, []string{"http/1.1", "spdy/3"}, []string{"spdy/3"}},
		{"no overlap", []string{"h2"}, []string{"http/1.1"}, nil},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			info := &tls.ClientHelloInfo{SupportedProtos: tc.offered}
			config, err := negotiateALPN(info, &tls.Config{}, &tls.Config{}, tc.preference, false, nil, "", testLogger())
			if err != nil {
				t.Fatalf("negotiateALPN: %v", err)
			}
			if !slices.Equal(config.NextProtos, tc.want) {
				t.Errorf("NextProtos = %v, want %v", config.NextProtos, tc.want)
			}
		})
	}
}
