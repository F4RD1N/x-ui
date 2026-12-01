package sub

import (
	"reflect"
	"testing"
)

func TestRealityClientSNIsSkipsWildcard(t *testing.T) {
	cases := []struct {
		in   any
		want []string
	}{
		{[]any{"a.example", "*", "b.example"}, []string{"a.example", "b.example"}},
		{[]any{"*"}, []string{}},
		{[]any{"*", "a.example"}, []string{"a.example"}},
		{[]any{"", "a.example", 5}, []string{"a.example"}},
		{nil, []string{}},
	}
	for _, c := range cases {
		if got := realityClientSNIs(c.in); !reflect.DeepEqual(got, c.want) {
			t.Fatalf("realityClientSNIs(%v) = %v, want %v", c.in, got, c.want)
		}
	}
}
