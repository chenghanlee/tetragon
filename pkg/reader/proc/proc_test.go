// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

package proc

import "testing"

func TestGetStatsKtime(t *testing.T) {
	tests := []struct {
		name       string
		startTicks string
		want       uint64
		wantErr    bool
	}{
		{name: "zero is a valid identity", startTicks: "0", want: 1},
		{name: "nonzero stays exact", startTicks: "1", want: 10_000_000},
		{name: "malformed stays invalid", startTicks: "invalid", wantErr: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			stats := make([]string, 22)
			stats[21] = test.startTicks

			got, err := GetStatsKtime(stats)
			if test.wantErr {
				if err == nil {
					t.Fatal("GetStatsKtime() returned no error")
				}
				return
			}
			if err != nil {
				t.Fatalf("GetStatsKtime() error = %v", err)
			}
			if got != test.want {
				t.Fatalf("GetStatsKtime() = %d, want %d", got, test.want)
			}
		})
	}
}
