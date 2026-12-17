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
	// MaxCollectionBytes refuses to read the elements of a collection whose
	// MEMORY USAGE exceeds it (the metadata is still shown).
	MaxCollectionBytes int64
	// CollectionBudget caps the total bytes of collection elements read for one view.
	CollectionBudget int
}

// DefaultLimits are sensible for interactive use.
var DefaultLimits = Limits{
	MaxValueBytes:      256 << 10,
	MaxElements:        500,
	ScanBatch:          1000,
	MaxScanCalls:       20,
	MaxCollectionBytes: 8 << 20,
	CollectionBudget:   1 << 20,
}

// exactMemoryBelow is the collection length up to which MEMORY USAGE is asked to
// look at every element (SAMPLES 0) rather than estimate from a sample.
const exactMemoryBelow = 10000

// elementBatch is how many collection elements are fetched per call, so that the
// byte budget is checked often.
const elementBatch = 50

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
	// TooLarge is true when the collection was not read because of its size.
	TooLarge bool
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

	if typ == "string" {
		if mem, err := s.client.Do(ctx, b.MemoryUsage().Key(key).Build()).AsInt64(); err == nil {
			v.Memory = mem
		}
		v.Length, err = s.client.Do(ctx, b.Strlen().Key(key).Build()).AsInt64()
		if err != nil {
			return v, err
		}
		raw, err := s.client.Do(ctx, b.Getrange().Key(key).Start(0).End(int64(s.limits.MaxValueBytes)-1).Build()).AsBytes()
		if err != nil {
			return v, err
		}
		v.Raw = raw
		v.Truncated = v.Length > int64(len(raw))
		return v, nil
	}

	switch typ {
	case "hash":
		v.Length, err = s.client.Do(ctx, b.Hlen().Key(key).Build()).AsInt64()
	case "list":
		v.Length, err = s.client.Do(ctx, b.Llen().Key(key).Build()).AsInt64()
	case "set":
		v.Length, err = s.client.Do(ctx, b.Scard().Key(key).Build()).AsInt64()
	case "zset":
		v.Length, err = s.client.Do(ctx, b.Zcard().Key(key).Build()).AsInt64()
	case "stream":
		v.Length, err = s.client.Do(ctx, b.Xlen().Key(key).Build()).AsInt64()
	default:
		return v, fmt.Errorf("unsupported type %q", typ)
	}
	if err != nil {
		return v, err
	}
	mu := b.MemoryUsage().Key(key)
	var memCmd valkey.Completed
	if v.Length <= exactMemoryBelow {
		memCmd = mu.Samples(0).Build()
	} else {
		memCmd = mu.Build()
	}
	if mem, err := s.client.Do(ctx, memCmd).AsInt64(); err == nil {
		v.Memory = mem
	}
	if v.Memory > s.limits.MaxCollectionBytes {
		v.TooLarge = true
		v.Truncated = v.Length > 0
		return v, nil
	}

	r := elementReader{max: s.limits.MaxElements, budget: s.limits.CollectionBudget}
	// Size batches from the average element size so a batch stays near the budget.
	batch := int64(elementBatch)
	if v.Memory > 0 && v.Length > 0 {
		if avg := v.Memory / v.Length; avg > 0 {
			batch = min(max(int64(s.limits.CollectionBudget)/(4*avg), 1), elementBatch)
		}
	}
	switch typ {
	case "hash":
		var cur uint64
		for !r.done() {
			e, err := s.client.Do(ctx, b.Hscan().Key(key).Cursor(cur).Count(batch).Build()).AsScanEntry()
			if err != nil {
				return v, err
			}
			for i := 0; i+1 < len(e.Elements) && !r.done(); i += 2 {
				r.add(Field{Name: e.Elements[i], Value: e.Elements[i+1]})
			}
			if cur = e.Cursor; cur == 0 {
				break
			}
		}
		sort.Slice(r.fields, func(i, j int) bool { return r.fields[i].Name < r.fields[j].Name })
	case "list":
		for start := int64(0); start < v.Length && !r.done(); start += batch {
			items, err := s.client.Do(ctx, b.Lrange().Key(key).Start(start).Stop(start+batch-1).Build()).AsStrSlice()
			if err != nil {
				return v, err
			}
			for i, it := range items {
				if r.done() {
					break
				}
				r.add(Field{Name: strconv.FormatInt(start+int64(i), 10), Value: it})
			}
			if int64(len(items)) < batch {
				break
			}
		}
	case "set":
		var cur uint64
		for !r.done() {
			e, err := s.client.Do(ctx, b.Sscan().Key(key).Cursor(cur).Count(batch).Build()).AsScanEntry()
			if err != nil {
				return v, err
			}
			for _, m := range e.Elements {
				if r.done() {
					break
				}
				r.add(Field{Value: m})
			}
			if cur = e.Cursor; cur == 0 {
				break
			}
		}
		sort.Slice(r.fields, func(i, j int) bool { return r.fields[i].Value < r.fields[j].Value })
	case "zset":
		for start := int64(0); start < v.Length && !r.done(); start += batch {
			zs, err := s.client.Do(ctx, b.Zrange().Key(key).Min(strconv.FormatInt(start, 10)).Max(strconv.FormatInt(start+batch-1, 10)).Withscores().Build()).AsZScores()
			if err != nil {
				return v, err
			}
			for _, z := range zs {
				if r.done() {
					break
				}
				r.add(Field{Name: strconv.FormatFloat(z.Score, 'g', -1, 64), Value: z.Member})
			}
			if int64(len(zs)) < batch {
				break
			}
		}
	case "stream":
		end := "+"
		for !r.done() {
			entries, err := s.client.Do(ctx, b.Xrevrange().Key(key).End(end).Start("-").Count(batch).Build()).AsXRange()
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
					if r.done() {
						break
					}
					r.add(Field{Name: e.ID + " " + f, Value: e.FieldValues[f]})
				}
				end = "(" + e.ID
			}
			if int64(len(entries)) < batch {
				break
			}
		}
	}
	v.Fields = r.fields
	if typ == "stream" {
		v.Truncated = r.done() // entries hold several fields, so counts don't compare
	} else {
		v.Truncated = v.Length > int64(len(v.Fields))
	}
	return v, nil
}

// elementReader accumulates collection elements up to a count and byte budget.
type elementReader struct {
	fields []Field
	max    int
	budget int
	used   int
}

func (r *elementReader) add(f Field) {
	r.fields = append(r.fields, f)
	r.used += len(f.Name) + len(f.Value)
}

func (r *elementReader) done() bool { return len(r.fields) >= r.max || r.used >= r.budget }
