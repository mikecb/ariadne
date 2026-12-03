// Package jvm inventories the crypto algorithms a Java program asks its
// security providers for, using the JVM's own flight recorder.
package jvm

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"strconv"
	"time"
)

// A flight recording is a sequence of chunks. Each chunk describes its own
// event types (the metadata event), so nothing here depends on a JDK version:
// an event is decoded by walking the fields its chunk declares. Values that
// repeat, strings among them, live in constant pools written by checkpoint
// events and are referred to by ID.

// Event is one decoded event: its type's name, its text and number fields,
// and the stack it was recorded on, innermost frame first, as
// "package/Class.method".
type Event struct {
	Type   string
	Time   time.Time
	Fields map[string]string
	Stack  []string
}

// ref is a value held in a constant pool.
type ref struct{ class, id int64 }

type jfrField struct {
	name  string
	class int64
	pool  bool
	array bool
}

type jfrClass struct {
	name   string
	fields []jfrField
}

type reader struct {
	b   []byte
	pos int
	err error
}

func (r *reader) fail() {
	if r.err == nil {
		r.err = errors.New("flight recording is truncated or malformed")
	}
	r.pos = len(r.b)
}

func (r *reader) byte() byte {
	if r.pos >= len(r.b) {
		r.fail()
		return 0
	}
	r.pos++
	return r.b[r.pos-1]
}

// varint reads a LEB128 integer of at most nine bytes; the ninth carries
// eight bits.
func (r *reader) varint() int64 {
	var v uint64
	for i := 0; i < 8; i++ {
		c := r.byte()
		v |= uint64(c&0x7f) << (7 * i)
		if c&0x80 == 0 {
			return int64(v)
		}
	}
	return int64(v | uint64(r.byte())<<56)
}

func (r *reader) skip(n int) {
	if n < 0 || r.pos+n > len(r.b) {
		r.fail()
		return
	}
	r.pos += n
}

func (r *reader) bytes(n int64) []byte {
	if n < 0 || int64(r.pos)+n > int64(len(r.b)) {
		r.fail()
		return nil
	}
	r.pos += int(n)
	return r.b[r.pos-int(n) : r.pos]
}

// str reads a string. ref is set instead when the string is in the constant
// pool.
func (r *reader) str() (s string, ref int64, pooled bool) {
	switch r.byte() {
	case 0, 1: // null, empty
	case 2:
		return "", r.varint(), true
	case 3, 5: // UTF-8, Latin-1
		enc := r.b[r.pos-1]
		raw := r.bytes(r.varint())
		if enc == 3 {
			return string(raw), 0, false
		}
		out := make([]rune, len(raw))
		for i, c := range raw {
			out[i] = rune(c)
		}
		return string(out), 0, false
	case 4: // UTF-16 code units, each a varint
		n := r.varint()
		if n < 0 || n > int64(len(r.b)) {
			r.fail()
			return
		}
		out := make([]rune, n)
		for i := range out {
			out[i] = rune(r.varint())
		}
		return string(out), 0, false
	default:
		r.fail()
	}
	return "", 0, false
}

type chunk struct {
	classes map[int64]*jfrClass
	pools   map[ref]any
	stringC int64 // the class ID of java.lang.String
	// Ticks to wall-clock time.
	startNanos, startTicks, ticksPerSec int64
}

// value reads one value of a class: a string for a primitive or a string, a
// ref for a pooled string, and a map of fields for anything else. depth
// bounds recursion on malformed input.
func (c *chunk) value(r *reader, class int64, depth int) any {
	cl := c.classes[class]
	if cl == nil || depth > 16 {
		r.fail()
		return nil
	}
	switch cl.name {
	case "boolean", "byte":
		return strconv.Itoa(int(r.byte()))
	case "char", "short", "int", "long":
		return strconv.FormatInt(r.varint(), 10)
	case "float":
		if b := r.bytes(4); b != nil {
			return strconv.FormatFloat(float64(math.Float32frombits(binary.BigEndian.Uint32(b))), 'g', -1, 32)
		}
		return nil
	case "double":
		if b := r.bytes(8); b != nil {
			return strconv.FormatFloat(math.Float64frombits(binary.BigEndian.Uint64(b)), 'g', -1, 64)
		}
		return nil
	case "java.lang.String":
		s, id, pooled := r.str()
		if pooled {
			return ref{class, id}
		}
		return s
	}
	out := make(map[string]any, len(cl.fields))
	for _, f := range cl.fields {
		out[f.name] = c.field(r, f, depth+1)
	}
	return out
}

func (c *chunk) field(r *reader, f jfrField, depth int) any {
	one := func() any {
		if f.pool {
			return ref{f.class, r.varint()}
		}
		return c.value(r, f.class, depth)
	}
	if !f.array {
		return one()
	}
	n := r.varint()
	if n < 0 || n > int64(len(r.b)) {
		r.fail()
		return nil
	}
	out := make([]any, 0, min(n, 256))
	for i := int64(0); i < n && r.err == nil; i++ {
		out = append(out, one())
	}
	return out
}

// text follows constant-pool references until it reaches a string; a
// structure with a single such field (a symbol) counts as that string.
func (c *chunk) text(v any) string {
	for depth := 0; depth < 8; depth++ {
		switch x := v.(type) {
		case string:
			return x
		case ref:
			v = c.pools[x]
		case map[string]any:
			if s, ok := x["string"]; ok {
				v = s
			} else {
				return ""
			}
		default:
			return ""
		}
	}
	return ""
}

// get follows references to a structure and returns one of its fields.
func (c *chunk) get(v any, name string) any {
	for depth := 0; depth < 8; depth++ {
		switch x := v.(type) {
		case ref:
			v = c.pools[x]
		case map[string]any:
			return x[name]
		default:
			return nil
		}
	}
	return nil
}

// stack names the frames of a stack trace value.
func (c *chunk) stack(v any) []string {
	frames, _ := c.get(v, "frames").([]any)
	out := make([]string, 0, len(frames))
	for _, f := range frames {
		m := c.get(f, "method")
		out = append(out, c.text(c.get(c.get(m, "type"), "name"))+"."+c.text(c.get(m, "name")))
	}
	return out
}

// metadata reads the event that declares the chunk's types.
func (c *chunk) metadata(r *reader) {
	r.varint() // size
	if r.varint() != 0 {
		r.fail()
		return
	}
	r.varint() // start
	r.varint() // duration
	r.varint() // metadata ID
	n := r.varint()
	if n < 0 || n > int64(len(r.b)) {
		r.fail()
		return
	}
	pool := make([]string, n)
	for i := range pool {
		pool[i], _, _ = r.str()
	}
	text := func() string {
		i := r.varint()
		if i < 0 || i >= int64(len(pool)) {
			r.fail()
			return ""
		}
		return pool[i]
	}
	// Elements nest: root, metadata, class, field. Only classes and their
	// fields matter here.
	var element func(cl *jfrClass, depth int)
	element = func(cl *jfrClass, depth int) {
		if depth > 8 || r.err != nil {
			r.fail()
			return
		}
		name := text()
		attrs := map[string]string{}
		for n := r.varint(); n > 0 && r.err == nil; n-- {
			k := text()
			attrs[k] = text()
		}
		switch name {
		case "class":
			id, _ := strconv.ParseInt(attrs["id"], 10, 64)
			cl = &jfrClass{name: attrs["name"]}
			c.classes[id] = cl
			if cl.name == "java.lang.String" {
				c.stringC = id
			}
		case "field":
			if cl != nil {
				id, _ := strconv.ParseInt(attrs["class"], 10, 64)
				cl.fields = append(cl.fields, jfrField{name: attrs["name"], class: id, pool: attrs["constantPool"] == "true", array: attrs["dimension"] != ""})
			}
		}
		for n := r.varint(); n > 0 && r.err == nil; n-- {
			element(cl, depth+1)
		}
	}
	element(nil, 0)
}

// checkpoint reads the constant pools a checkpoint event carries.
func (c *chunk) checkpoint(r *reader) {
	r.varint() // start
	r.varint() // duration
	r.varint() // offset of the previous checkpoint
	r.byte()   // kind of checkpoint
	for pools := r.varint(); pools > 0 && r.err == nil; pools-- {
		class := r.varint()
		for n := r.varint(); n > 0 && r.err == nil; n-- {
			id := r.varint()
			c.pools[ref{class, id}] = c.value(r, class, 0)
		}
	}
}

// Parse decodes the events of one type from a flight recording. declared is
// false if the JVM that wrote it has no such event type.
func Parse(data []byte, eventType string) (out []Event, declared bool, err error) {
	want := map[string]bool{eventType: true}
	for off := 0; off < len(data); {
		h := data[off:]
		if len(h) < 68 || string(h[:4]) != "FLR\x00" {
			return out, declared, errors.New("not a flight recording")
		}
		if major := binary.BigEndian.Uint16(h[4:]); major != 2 {
			return out, declared, fmt.Errorf("flight recording format %d is not supported", major)
		}
		size := int64(binary.BigEndian.Uint64(h[8:]))
		meta := int64(binary.BigEndian.Uint64(h[24:]))
		if size < 68 || size > int64(len(h)) || meta < 68 || meta >= size {
			return out, declared, errors.New("flight recording is truncated or malformed")
		}
		c := &chunk{classes: map[int64]*jfrClass{}, pools: map[ref]any{},
			startNanos: int64(binary.BigEndian.Uint64(h[32:])), startTicks: int64(binary.BigEndian.Uint64(h[48:])),
			ticksPerSec: int64(binary.BigEndian.Uint64(h[56:]))}
		if binary.BigEndian.Uint32(h[64:])&1 == 0 {
			return out, declared, errors.New("flight recording without compressed integers is not supported")
		}
		body := h[:size]
		mr := &reader{b: body, pos: int(meta)}
		c.metadata(mr)
		if mr.err != nil {
			return out, declared, mr.err
		}
		for _, cl := range c.classes {
			declared = declared || want[cl.name]
		}
		// Constant pools first: an event can refer to a string that a later
		// checkpoint defines.
		var events []*reader
		var kinds []*jfrClass
		for pos := 68; pos < len(body); {
			r := &reader{b: body, pos: pos}
			n := r.varint()
			if r.err != nil || n <= 0 || int64(pos)+n > int64(len(body)) {
				return out, declared, errors.New("flight recording is truncated or malformed")
			}
			r.b = body[:int64(pos)+n]
			switch id := r.varint(); {
			case id == 1:
				c.checkpoint(r)
				if r.err != nil {
					return out, declared, r.err
				}
			case id > 1:
				if cl := c.classes[id]; cl != nil && want[cl.name] {
					events, kinds = append(events, r), append(kinds, cl)
				}
			}
			pos += int(n)
		}
		for i, r := range events {
			e := Event{Type: kinds[i].name, Fields: map[string]string{}}
			for _, f := range kinds[i].fields {
				v := c.field(r, f, 0)
				switch {
				case f.name == "stackTrace":
					e.Stack = c.stack(v)
				case f.class == c.stringC && !f.array:
					e.Fields[f.name] = c.text(v)
				default:
					if s, ok := v.(string); ok {
						e.Fields[f.name] = s
					}
				}
			}
			if r.err != nil {
				return out, declared, r.err
			}
			if ticks, err := strconv.ParseInt(e.Fields["startTime"], 10, 64); err == nil && c.ticksPerSec > 0 {
				d := ticks - c.startTicks
				nanos := c.startNanos + d/c.ticksPerSec*1e9 + d%c.ticksPerSec*1e9/c.ticksPerSec
				e.Time = time.Unix(0, nanos)
			}
			out = append(out, e)
		}
		off += int(size)
	}
	return out, declared, nil
}
