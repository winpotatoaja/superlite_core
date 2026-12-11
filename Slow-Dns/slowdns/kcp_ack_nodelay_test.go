package main

import "testing"

func TestSelectKCPACKNoDelayOverride(t *testing.T) {
	native, err := selectHTTPcustomKCPProfile("native")
	if err != nil {
		t.Fatal(err)
	}
	conservative, err := selectHTTPcustomKCPProfile("conservative")
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name    string
		profile httpCustomKCPProfile
		override string
		want    bool
		wantErr bool
	}{
		{name: "native profile default", profile: native, override: "profile", want: true},
		{name: "conservative profile default", profile: conservative, override: "profile", want: false},
		{name: "force true", profile: conservative, override: "true", want: true},
		{name: "force false", profile: native, override: "false", want: false},
		{name: "case and whitespace", profile: native, override: " OFF ", want: false},
		{name: "invalid override", profile: native, override: "automatic", wantErr: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := selectKCPACKNoDelay(test.profile, test.override)
			if test.wantErr {
				if err == nil {
					t.Fatal("expected an error for invalid override")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got != test.want {
				t.Fatalf("got %t, want %t", got, test.want)
			}
		})
	}
}
