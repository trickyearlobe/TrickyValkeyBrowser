package store

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/valkey-io/valkey-go"
)

// Integration test: set TVB_TEST_VALKEY_ADDR (e.g. localhost:6379) to a disposable
// server. The test writes and deletes keys under the prefix "tvbtest:".
func TestStoreIntegration(t *testing.T) {
	addr := os.Getenv("TVB_TEST_VALKEY_ADDR")
	if addr == "" {
		t.Skip("TVB_TEST_VALKEY_ADDR not set")
	}
	ctx := context.Background()
	admin, err := valkey.NewClient(valkey.ClientOption{InitAddress: []string{addr}, DisableCache: true, ForceSingleClient: true})
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	b := admin.B()
	cmds := valkey.Commands{
		b.Set().Key("tvbtest:s").Value(strings.Repeat("x", 100)).ExSeconds(300).Build(),
		b.Hset().Key("tvbtest:h").FieldValue().FieldValue("a", "1").FieldValue("b", "2").Build(),
		b.Rpush().Key("tvbtest:l").Element("x", "y", "z").Build(),
		b.Sadd().Key("tvbtest:set").Member("m1", "m2").Build(),
		b.Zadd().Key("tvbtest:z").ScoreMember().ScoreMember(1, "one").ScoreMember(2, "two").Build(),
		b.Xadd().Key("tvbtest:x").Id("*").FieldValue().FieldValue("f", "v").Build(),
	}
	for _, r := range admin.DoMulti(ctx, cmds...) {
		if err := r.Error(); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		admin.Do(context.Background(), b.Del().Key("tvbtest:s", "tvbtest:h", "tvbtest:l", "tvbtest:set", "tvbtest:z", "tvbtest:x").Build())
	})

	lim := DefaultLimits
	lim.MaxValueBytes = 10
	lim.MaxElements = 2
	s, err := New(Options{Addr: addr}, lim)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.Ping(ctx); err != nil {
		t.Fatal(err)
	}

	page, err := s.Scan(ctx, "tvbtest:*", 0, 100, func(k string) bool { return k != "tvbtest:x" })
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Keys) != 5 || page.Cursor != 0 {
		t.Fatalf("scan: %+v", page)
	}

	v, err := s.Get(ctx, "tvbtest:s")
	if err != nil || v.Type != "string" || len(v.Raw) != 10 || !v.Truncated || v.Length != 100 || v.TTL <= 0 || v.TTL > 300*time.Second {
		t.Fatalf("string: %+v %v", v, err)
	}
	for key, typ := range map[string]string{"tvbtest:h": "hash", "tvbtest:l": "list", "tvbtest:set": "set", "tvbtest:z": "zset", "tvbtest:x": "stream"} {
		v, err := s.Get(ctx, key)
		if err != nil || v.Type != typ || len(v.Fields) == 0 || len(v.Fields) > 2 {
			t.Fatalf("%s: %+v %v", key, v, err)
		}
		if v.TTL != -1 {
			t.Errorf("%s: want no expiry, got %v", key, v.TTL)
		}
	}
	if v, _ := s.Get(ctx, "tvbtest:l"); !v.Truncated {
		t.Error("list of 3 with limit 2 should be truncated")
	}
	if _, err := s.Get(ctx, "tvbtest:missing"); err != ErrNotFound {
		t.Fatalf("missing: %v", err)
	}
}

// Large collection elements must not be read whole into memory.
func TestStoreLargeCollections(t *testing.T) {
	addr := os.Getenv("TVB_TEST_VALKEY_ADDR")
	if addr == "" {
		t.Skip("TVB_TEST_VALKEY_ADDR not set")
	}
	ctx := context.Background()
	admin, err := valkey.NewClient(valkey.ClientOption{InitAddress: []string{addr}, DisableCache: true, ForceSingleClient: true})
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	b := admin.B()
	big := strings.Repeat("z", 3<<20)
	for i := 0; i < 5; i++ {
		if err := admin.Do(ctx, b.Rpush().Key("tvbtest:biglist").Element(big).Build()).Error(); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 6; i++ {
		if err := admin.Do(ctx, b.Rpush().Key("tvbtest:medlist").Element(strings.Repeat("m", 400<<10)).Build()).Error(); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { admin.Do(context.Background(), b.Del().Key("tvbtest:biglist", "tvbtest:medlist").Build()) })

	s, err := New(Options{Addr: addr}, DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	v, err := s.Get(ctx, "tvbtest:biglist")
	if err != nil {
		t.Fatal(err)
	}
	if !v.TooLarge || len(v.Fields) != 0 || v.Length != 5 || v.Memory < 15<<20 {
		t.Fatalf("15 MiB list should be refused: tooLarge=%v fields=%d len=%d mem=%d", v.TooLarge, len(v.Fields), v.Length, v.Memory)
	}
	// 2.4 MiB list: under the size gate, but the 1 MiB budget stops reading early.
	v, err = s.Get(ctx, "tvbtest:medlist")
	if err != nil {
		t.Fatal(err)
	}
	if v.TooLarge || !v.Truncated || len(v.Fields) >= 6 || len(v.Fields) == 0 {
		t.Fatalf("budget should stop the read: tooLarge=%v truncated=%v fields=%d", v.TooLarge, v.Truncated, len(v.Fields))
	}
}
