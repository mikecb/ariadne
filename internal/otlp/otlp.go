// Package otlp carries Ariadne's records as OpenTelemetry logs, over OTLP/HTTP
// with the JSON encoding: to an OpenTelemetry Collector, or to Ariadne's own
// aggregator, which receives the same protocol.
//
// Each record is one log record. Its body is the record itself as a
// structured value (a key-value list), so a log backend can query its fields;
// the conversion back to the JSON line a capture file holds is exact, keys in
// their original order. The attribute event.name says what kind of record it
// is ("ariadne.handshake"). Where the records came from (host, kernel, the
// agent's run) is on the resource, as OpenTelemetry's semantic conventions
// name it.
//
// Only the types and fields Ariadne uses are modelled. The JSON encoding
// follows OTLP's: 64-bit integers are decimal strings, enums are numbers.
package otlp

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// Int64 is a 64-bit integer, written as OTLP's JSON encoding writes one: a
// decimal string. A plain JSON number is also accepted.
type Int64 int64

func (i Int64) MarshalJSON() ([]byte, error) {
	return []byte(`"` + strconv.FormatInt(int64(i), 10) + `"`), nil
}

func (i *Int64) UnmarshalJSON(b []byte) error {
	s := strings.Trim(string(b), `"`)
	if s == "" || s == "null" {
		*i = 0
		return nil
	}
	v, err := strconv.ParseInt(s, 10, 64)
	*i = Int64(v)
	return err
}

// Uint64 is Int64 for unsigned values, such as times in nanoseconds.
type Uint64 uint64

func (u Uint64) MarshalJSON() ([]byte, error) {
	return []byte(`"` + strconv.FormatUint(uint64(u), 10) + `"`), nil
}

func (u *Uint64) UnmarshalJSON(b []byte) error {
	s := strings.Trim(string(b), `"`)
	if s == "" || s == "null" {
		*u = 0
		return nil
	}
	v, err := strconv.ParseUint(s, 10, 64)
	*u = Uint64(v)
	return err
}

// AnyValue is one of a string, boolean, integer, double, array or key-value
// list.
type AnyValue struct {
	StringValue *string       `json:"stringValue,omitempty"`
	BoolValue   *bool         `json:"boolValue,omitempty"`
	IntValue    *Int64        `json:"intValue,omitempty"`
	DoubleValue *float64      `json:"doubleValue,omitempty"`
	ArrayValue  *ArrayValue   `json:"arrayValue,omitempty"`
	KvlistValue *KeyValueList `json:"kvlistValue,omitempty"`
	BytesValue  *string       `json:"bytesValue,omitempty"`
}

type ArrayValue struct {
	Values []AnyValue `json:"values"`
}

type KeyValueList struct {
	Values []KeyValue `json:"values"`
}

type KeyValue struct {
	Key   string   `json:"key"`
	Value AnyValue `json:"value"`
}

// String returns a string-valued AnyValue.
func String(s string) AnyValue { return AnyValue{StringValue: &s} }

// Strings returns an array of strings.
func Strings(ss []string) AnyValue {
	a := &ArrayValue{Values: []AnyValue{}}
	for _, s := range ss {
		a.Values = append(a.Values, String(s))
	}
	return AnyValue{ArrayValue: a}
}

// Attr returns the value of a string attribute, or "".
func Attr(attrs []KeyValue, key string) string {
	for _, kv := range attrs {
		if kv.Key == key && kv.Value.StringValue != nil {
			return *kv.Value.StringValue
		}
	}
	return ""
}

// AttrStrings returns the value of an array-of-strings attribute.
func AttrStrings(attrs []KeyValue, key string) []string {
	for _, kv := range attrs {
		if kv.Key == key && kv.Value.ArrayValue != nil {
			var out []string
			for _, v := range kv.Value.ArrayValue.Values {
				if v.StringValue != nil {
					out = append(out, *v.StringValue)
				}
			}
			return out
		}
	}
	return nil
}

// Severity numbers, from OpenTelemetry's log data model.
const SeverityInfo = 9

type LogRecord struct {
	TimeUnixNano         Uint64     `json:"timeUnixNano,omitempty"`
	ObservedTimeUnixNano Uint64     `json:"observedTimeUnixNano,omitempty"`
	SeverityNumber       int        `json:"severityNumber,omitempty"`
	SeverityText         string     `json:"severityText,omitempty"`
	Body                 *AnyValue  `json:"body,omitempty"`
	Attributes           []KeyValue `json:"attributes,omitempty"`
}

type Scope struct {
	Name    string `json:"name,omitempty"`
	Version string `json:"version,omitempty"`
}

type ScopeLogs struct {
	Scope      Scope       `json:"scope"`
	LogRecords []LogRecord `json:"logRecords"`
}

type Resource struct {
	Attributes []KeyValue `json:"attributes,omitempty"`
}

type ResourceLogs struct {
	Resource  Resource    `json:"resource"`
	ScopeLogs []ScopeLogs `json:"scopeLogs"`
}

// Request is an ExportLogsServiceRequest.
type Request struct {
	ResourceLogs []ResourceLogs `json:"resourceLogs"`
}

// Response is an ExportLogsServiceResponse.
type Response struct {
	PartialSuccess *PartialSuccess `json:"partialSuccess,omitempty"`
}

type PartialSuccess struct {
	RejectedLogRecords Int64  `json:"rejectedLogRecords,omitempty"`
	ErrorMessage       string `json:"errorMessage,omitempty"`
}

// ScopeName names the instrumentation scope of Ariadne's records.
const ScopeName = "ariadne"

// EventPrefix starts the event.name of every Ariadne record.
const EventPrefix = "ariadne."

// FromJSON converts a JSON value to an AnyValue, keeping the keys of objects
// in order. Integers become intValue and other numbers doubleValue.
func FromJSON(b []byte) (AnyValue, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	v, err := fromTokens(dec)
	if err != nil {
		return AnyValue{}, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return AnyValue{}, errors.New("trailing data after the JSON value")
	}
	return v, nil
}

func fromTokens(dec *json.Decoder) (AnyValue, error) {
	tok, err := dec.Token()
	if err != nil {
		return AnyValue{}, err
	}
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			l := &KeyValueList{Values: []KeyValue{}}
			for dec.More() {
				k, err := dec.Token()
				if err != nil {
					return AnyValue{}, err
				}
				key, _ := k.(string)
				v, err := fromTokens(dec)
				if err != nil {
					return AnyValue{}, err
				}
				l.Values = append(l.Values, KeyValue{Key: key, Value: v})
			}
			if _, err := dec.Token(); err != nil {
				return AnyValue{}, err
			}
			return AnyValue{KvlistValue: l}, nil
		case '[':
			a := &ArrayValue{Values: []AnyValue{}}
			for dec.More() {
				v, err := fromTokens(dec)
				if err != nil {
					return AnyValue{}, err
				}
				a.Values = append(a.Values, v)
			}
			if _, err := dec.Token(); err != nil {
				return AnyValue{}, err
			}
			return AnyValue{ArrayValue: a}, nil
		}
		return AnyValue{}, fmt.Errorf("unexpected %v", t)
	case string:
		return String(t), nil
	case bool:
		return AnyValue{BoolValue: &t}, nil
	case json.Number:
		if i, err := strconv.ParseInt(string(t), 10, 64); err == nil {
			v := Int64(i)
			return AnyValue{IntValue: &v}, nil
		}
		f, err := t.Float64()
		if err != nil {
			return AnyValue{}, err
		}
		return AnyValue{DoubleValue: &f}, nil
	case nil:
		return AnyValue{}, nil
	}
	return AnyValue{}, fmt.Errorf("unexpected token %v", tok)
}

// ToJSON converts an AnyValue back to JSON. An empty AnyValue is null.
func ToJSON(v AnyValue) ([]byte, error) {
	var b bytes.Buffer
	if err := writeJSON(&b, v, 0); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// maxDepth bounds nesting in values received from the network.
const maxDepth = 32

func writeJSON(b *bytes.Buffer, v AnyValue, depth int) error {
	if depth > maxDepth {
		return errors.New("value nested too deeply")
	}
	switch {
	case v.StringValue != nil:
		s, _ := json.Marshal(*v.StringValue)
		b.Write(s)
	case v.BoolValue != nil:
		b.WriteString(strconv.FormatBool(*v.BoolValue))
	case v.IntValue != nil:
		b.WriteString(strconv.FormatInt(int64(*v.IntValue), 10))
	case v.DoubleValue != nil:
		s, err := json.Marshal(*v.DoubleValue)
		if err != nil {
			return err
		}
		b.Write(s)
	case v.BytesValue != nil:
		s, _ := json.Marshal(*v.BytesValue)
		b.Write(s)
	case v.ArrayValue != nil:
		b.WriteByte('[')
		for i, e := range v.ArrayValue.Values {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := writeJSON(b, e, depth+1); err != nil {
				return err
			}
		}
		b.WriteByte(']')
	case v.KvlistValue != nil:
		b.WriteByte('{')
		for i, kv := range v.KvlistValue.Values {
			if i > 0 {
				b.WriteByte(',')
			}
			k, _ := json.Marshal(kv.Key)
			b.Write(k)
			b.WriteByte(':')
			if err := writeJSON(b, kv.Value, depth+1); err != nil {
				return err
			}
		}
		b.WriteByte('}')
	default:
		b.WriteString("null")
	}
	return nil
}
