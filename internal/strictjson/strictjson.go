// Package strictjson provides a small, stdlib-only token-stream walker
// shared by internal/manifest and pkg/telemetry to reject duplicate JSON
// keys at any nesting depth, documents nested deeper than a caller-supplied
// bound, and malformed JSON, without building any Go value. Callers layer
// their own root-key validation (e.g. case-exact field names) via
// rootKeyOK.
package strictjson

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// frame tracks one level of JSON object/array nesting while walking tokens.
type frame struct {
	isObject bool
	needKey  bool
	seen     map[string]bool
	root     bool
}

// CheckStructure walks raw as a token stream to reject duplicate keys at any
// nesting depth, documents nested deeper than maxDepth, and malformed JSON.
// If rootKeyOK is non-nil, every key seen at the root object is passed to it
// after the root object closes; a false return rejects the document. It
// does not check for trailing data after the top-level value — callers that
// need that (as internal/manifest and pkg/telemetry do) check it themselves
// via a second json.Decoder.Decode call after this passes.
func CheckStructure(raw []byte, maxDepth int, rootKeyOK func(key string) bool) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	var stack []*frame

	consumeValue := func() {
		if len(stack) > 0 {
			top := stack[len(stack)-1]
			if top.isObject {
				top.needKey = true
			}
		}
	}

	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("strictjson: malformed JSON: %w", err)
		}

		if delim, ok := tok.(json.Delim); ok {
			switch delim {
			case '{':
				if len(stack) >= maxDepth {
					return fmt.Errorf("strictjson: JSON nesting depth exceeds max %d", maxDepth)
				}
				stack = append(stack, &frame{isObject: true, needKey: true, seen: map[string]bool{}, root: len(stack) == 0})
			case '[':
				if len(stack) >= maxDepth {
					return fmt.Errorf("strictjson: JSON nesting depth exceeds max %d", maxDepth)
				}
				stack = append(stack, &frame{isObject: false})
			case '}', ']':
				if len(stack) == 0 {
					return errors.New("strictjson: malformed JSON: unbalanced closing delimiter")
				}
				closed := stack[len(stack)-1]
				stack = stack[:len(stack)-1]
				if closed.isObject && closed.root && rootKeyOK != nil {
					for k := range closed.seen {
						if !rootKeyOK(k) {
							return fmt.Errorf("strictjson: unexpected or non-exact-case top-level field %q", k)
						}
					}
				}
				consumeValue()
			}
			continue
		}

		if len(stack) > 0 && stack[len(stack)-1].isObject && stack[len(stack)-1].needKey {
			top := stack[len(stack)-1]
			key, _ := tok.(string)
			if top.seen[key] {
				return fmt.Errorf("strictjson: duplicate JSON key %q", key)
			}
			top.seen[key] = true
			top.needKey = false
		} else {
			consumeValue()
		}
	}
	return nil
}

// CheckTrailing reports an error if dec has more than one top-level JSON
// value, i.e. anything other than io.EOF follows the first Decode call's
// value. Callers pass the same *json.Decoder used for the real Decode.
func CheckTrailing(dec *json.Decoder) error {
	if err := dec.Decode(new(struct{})); err != io.EOF {
		if err == nil {
			return errors.New("strictjson: trailing data after JSON value")
		}
		return fmt.Errorf("strictjson: trailing data: %w", err)
	}
	return nil
}
