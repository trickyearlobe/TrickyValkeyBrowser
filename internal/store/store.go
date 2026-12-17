// Package store reads keys and values from Valkey (or Redis). It only ever issues
// read commands; pair it with a read-only ACL user for defence in depth.
package store

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"time"

	"github.com/valkey-io/valkey-go"
)

// Options configures the connection.
type Options struct {
	Addr     string
	Username string
	Password string
	DB       int
	TLS      bool
	// TLSServerName overrides the name verified in the server certificate.
	TLSServerName string
}

// Limits bound how much is read for a single page or value.
type Limits struct {
	MaxValueBytes int // bytes of a string value
	MaxElements   int // elements of a collection
	ScanBatch     int // COUNT hint per SCAN call
	MaxScanCalls  int // SCAN calls per page request
}

// DefaultLimits are sensible for interactive use.
var DefaultLimits = Limits{MaxValueBytes: 256 << 10, MaxElements: 500, ScanBatch: 1000, MaxScanCalls: 50}

// Store is a read-only view of a Valkey database.
type Store struct {
	client valkey.Client
	limits Limits
}

// New connects to Valkey.
func New(opts Options, limits Limits) (*Store, error) {
	co := valkey.ClientOption{
		InitAddress:       []string{opts.Addr},
		Username:          opts.Username,
		Password:          opts.Password,
		SelectDB:          opts.DB,
		ClientName:        "trickyvalkeybrowser",
		DisableCache:      true, // no CLIENT TRACKING: keeps the ACL footprint minimal
		ForceSingleClient: true, // no CLUSTER SLOTS probing
		DisableRetry:      true,
	}
	if opts.TLS {
		co.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, ServerName: opts.TLSServerName}
	}
	c, err := valkey.NewClient(co)
	if err != nil {
		return nil, err
	}
	return &Store{client: c, limits: limits}, nil
}

// Close releases connections.
func (s *Store) Close() { s.client.Close() }

// Ping checks connectivity.
func (s *Store) Ping(ctx context.Context) error {
	return s.client.Do(ctx, s.client.B().Ping().Build()).Error()
}

// Page is one page of key names.
type Page struct {
	Keys []string
	// Cursor is the SCAN cursor to continue from; 0 means the scan is complete.
	Cursor  uint64
	Scanned int
}

// Scan returns up to want keys matching the server-side pattern match for which
// keep returns true, starting at cursor.
func (s *Store) Scan(ctx context.Context, match string, cursor uint64, want int, keep func(string) bool) (Page, error) {
	var p Page
	for calls := 0; calls < s.limits.MaxScanCalls; calls++ {
		e, err := s.client.Do(ctx, s.client.B().Scan().Cursor(cursor).Match(match).Count(int64(s.limits.ScanBatch)).Build()).AsScanEntry()
		if err != nil {
			return p, err
		}
		p.Scanned += len(e.Elements)
		for _, k := range e.Elements {
			if keep(k) {
				p.Keys = append(p.Keys, k)
			}
		}
		cursor = e.Cursor
		if cursor == 0 || len(p.Keys) >= want {
			break
		}
	}
	sort.Strings(p.Keys)
	p.Cursor = cursor
	return p, nil
}

// Field is one element of a collection value.
type Field struct {
	Name  string // hash field, zset score, stream entry ID or list index; empty for sets
	Value string
}

// Value is a key's metadata and (possibly truncated) content.
type Value struct {
	Key       string
	Type      string
	TTL       time.Duration // -1 no expiry
	Memory    int64         // -1 when unavailable
	Length    int64         // bytes for strings, elements for collections
	Raw       []byte        // string values
	Fields    []Field       // collection values
	Truncated bool
}

// ErrNotFound is returned for keys that do not exist (or expired).
var ErrNotFound = errors.New("key not found")

// Get reads key.
func (s *Store) Get(ctx context.Context, key string) (Value, error) {
	b := s.client.B()
	v := Value{Key: key, Memory: -1}
	typ, err := s.client.Do(ctx, b.Type().Key(key).Build()).ToString()
	if err != nil {
		return v, err
	}
	if typ == "none" {
		return v, ErrNotFound
	}
	v.Type = typ
	if ms, err := s.client.Do(ctx, b.Pttl().Key(key).Build()).AsInt64(); err == nil {
		if ms < 0 {
			v.TTL = -1
		} else {
			v.TTL = time.Duration(ms) * time.Millisecond
		}
	}
	if mem, err := s.client.Do(ctx, b.MemoryUsage().Key(key).Build()).AsInt64(); err == nil {
		v.Memory = mem
	}
	max := int64(s.limits.MaxElements)
	switch typ {
	case "string":
		v.Length, err = s.client.Do(ctx, b.Strlen().Key(key).Build()).AsInt64()
		if err != nil {
			return v, err
		}
		end := int64(s.limits.MaxValueBytes) - 1
		raw, err := s.client.Do(ctx, b.Getrange().Key(key).Start(0).End(end).Build()).AsBytes()
		if err != nil {
			return v, err
		}
		v.Raw = raw
		v.Truncated = v.Length > int64(len(raw))
	case "hash":
		v.Length, _ = s.client.Do(ctx, b.Hlen().Key(key).Build()).AsInt64()
		var cur uint64
		for {
			e, err := s.client.Do(ctx, b.Hscan().Key(key).Cursor(cur).Count(200).Build()).AsScanEntry()
			if err != nil {
				return v, err
			}
			for i := 0; i+1 < len(e.Elements); i += 2 {
				v.Fields = append(v.Fields, Field{Name: e.Elements[i], Value: e.Elements[i+1]})
			}
			cur = e.Cursor
			if cur == 0 || int64(len(v.Fields)) >= max {
				break
			}
		}
		sort.Slice(v.Fields, func(i, j int) bool { return v.Fields[i].Name < v.Fields[j].Name })
	case "list":
		v.Length, _ = s.client.Do(ctx, b.Llen().Key(key).Build()).AsInt64()
		items, err := s.client.Do(ctx, b.Lrange().Key(key).Start(0).Stop(max-1).Build()).AsStrSlice()
		if err != nil {
			return v, err
		}
		for i, it := range items {
			v.Fields = append(v.Fields, Field{Name: strconv.Itoa(i), Value: it})
		}
	case "set":
		v.Length, _ = s.client.Do(ctx, b.Scard().Key(key).Build()).AsInt64()
		var cur uint64
		for {
			e, err := s.client.Do(ctx, b.Sscan().Key(key).Cursor(cur).Count(200).Build()).AsScanEntry()
			if err != nil {
				return v, err
			}
			for _, m := range e.Elements {
				v.Fields = append(v.Fields, Field{Value: m})
			}
			cur = e.Cursor
			if cur == 0 || int64(len(v.Fields)) >= max {
				break
			}
		}
		sort.Slice(v.Fields, func(i, j int) bool { return v.Fields[i].Value < v.Fields[j].Value })
	case "zset":
		v.Length, _ = s.client.Do(ctx, b.Zcard().Key(key).Build()).AsInt64()
		zs, err := s.client.Do(ctx, b.Zrange().Key(key).Min("0").Max(strconv.FormatInt(max-1, 10)).Withscores().Build()).AsZScores()
		if err != nil {
			return v, err
		}
		for _, z := range zs {
			v.Fields = append(v.Fields, Field{Name: strconv.FormatFloat(z.Score, 'g', -1, 64), Value: z.Member})
		}
	case "stream":
		v.Length, _ = s.client.Do(ctx, b.Xlen().Key(key).Build()).AsInt64()
		entries, err := s.client.Do(ctx, b.Xrevrange().Key(key).End("+").Start("-").Count(max).Build()).AsXRange()
		if err != nil {
			return v, err
		}
		for _, e := range entries {
			names := make([]string, 0, len(e.FieldValues))
			for f := range e.FieldValues {
				names = append(names, f)
			}
			sort.Strings(names)
			for _, f := range names {
				v.Fields = append(v.Fields, Field{Name: e.ID + " " + f, Value: e.FieldValues[f]})
			}
		}
	default:
		return v, fmt.Errorf("unsupported type %q", typ)
	}
	if typ != "string" && v.Length > int64(len(v.Fields)) {
		v.Truncated = true
	}
	if int64(len(v.Fields)) > max {
		v.Fields = v.Fields[:max]
		v.Truncated = true
	}
	return v, nil
}
