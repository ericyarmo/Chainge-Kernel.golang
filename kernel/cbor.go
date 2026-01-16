package kernel

import (
	"bytes"
	"encoding/binary"
	"fmt"
)

// CBOR major types
const (
	cborUint     = 0x00 // Major type 0: unsigned integer
	cborBytes    = 0x40 // Major type 2: byte string
	cborText     = 0x60 // Major type 3: text string
	cborArray    = 0x80 // Major type 4: array
	cborMap      = 0xa0 // Major type 5: map
)

// encodeHead writes a CBOR type header with the given major type and value.
func encodeHead(buf *bytes.Buffer, major byte, value uint64) {
	if value <= 23 {
		buf.WriteByte(major | byte(value))
	} else if value <= 0xFF {
		buf.WriteByte(major | 24)
		buf.WriteByte(byte(value))
	} else if value <= 0xFFFF {
		buf.WriteByte(major | 25)
		b := make([]byte, 2)
		binary.BigEndian.PutUint16(b, uint16(value))
		buf.Write(b)
	} else if value <= 0xFFFFFFFF {
		buf.WriteByte(major | 26)
		b := make([]byte, 4)
		binary.BigEndian.PutUint32(b, uint32(value))
		buf.Write(b)
	} else {
		buf.WriteByte(major | 27)
		b := make([]byte, 8)
		binary.BigEndian.PutUint64(b, value)
		buf.Write(b)
	}
}

// encodeBytes writes a CBOR byte string.
func encodeBytes(buf *bytes.Buffer, data []byte) {
	encodeHead(buf, cborBytes, uint64(len(data)))
	buf.Write(data)
}

// encodeText writes a CBOR text string.
func encodeText(buf *bytes.Buffer, text string) {
	encodeHead(buf, cborText, uint64(len(text)))
	buf.WriteString(text)
}

// encodeTextBytes writes a CBOR text string key as bytes (for comparison).
func encodeTextBytes(text string) []byte {
	var buf bytes.Buffer
	encodeText(&buf, text)
	return buf.Bytes()
}

// canonicalKeys returns the DAG-CBOR canonical key order.
// Keys are sorted by their CBOR-encoded form.
// For the receipt: "refs" (4 bytes), "author" (6), "schema" (6), "payload" (7), "signature" (9)
// When sorted by CBOR encoding: refs < author < schema < payload < signature
var canonicalKeys = []string{"refs", "author", "schema", "payload", "signature"}
var contentKeys = []string{"refs", "author", "schema", "payload"}

// EncodeContent encodes the receipt content (without signature) as canonical CBOR.
func EncodeContent(author []byte, schema string, refs [][]byte, payload []byte) []byte {
	var buf bytes.Buffer

	// Map with 4 items
	encodeHead(&buf, cborMap, 4)

	// Keys in canonical order: refs, author, schema, payload

	// "refs" -> array of byte strings
	encodeText(&buf, "refs")
	encodeHead(&buf, cborArray, uint64(len(refs)))
	for _, ref := range refs {
		encodeBytes(&buf, ref)
	}

	// "author" -> bytes
	encodeText(&buf, "author")
	encodeBytes(&buf, author)

	// "schema" -> text
	encodeText(&buf, "schema")
	encodeText(&buf, schema)

	// "payload" -> bytes
	encodeText(&buf, "payload")
	encodeBytes(&buf, payload)

	return buf.Bytes()
}

// EncodeReceipt encodes a complete receipt as canonical CBOR.
func EncodeReceipt(author []byte, schema string, refs [][]byte, payload, signature []byte) []byte {
	var buf bytes.Buffer

	// Map with 5 items
	encodeHead(&buf, cborMap, 5)

	// Keys in canonical order: refs, author, schema, payload, signature

	// "refs" -> array of byte strings
	encodeText(&buf, "refs")
	encodeHead(&buf, cborArray, uint64(len(refs)))
	for _, ref := range refs {
		encodeBytes(&buf, ref)
	}

	// "author" -> bytes
	encodeText(&buf, "author")
	encodeBytes(&buf, author)

	// "schema" -> text
	encodeText(&buf, "schema")
	encodeText(&buf, schema)

	// "payload" -> bytes
	encodeText(&buf, "payload")
	encodeBytes(&buf, payload)

	// "signature" -> bytes
	encodeText(&buf, "signature")
	encodeBytes(&buf, signature)

	return buf.Bytes()
}

// decodeHead reads a CBOR type header and returns the major type and value.
func decodeHead(data []byte, pos *int) (byte, uint64, error) {
	if *pos >= len(data) {
		return 0, 0, fmt.Errorf("unexpected end of data")
	}

	initial := data[*pos]
	*pos++
	major := initial & 0xe0
	info := initial & 0x1f

	var value uint64
	switch {
	case info <= 23:
		value = uint64(info)
	case info == 24:
		if *pos >= len(data) {
			return 0, 0, fmt.Errorf("unexpected end of data")
		}
		value = uint64(data[*pos])
		*pos++
	case info == 25:
		if *pos+2 > len(data) {
			return 0, 0, fmt.Errorf("unexpected end of data")
		}
		value = uint64(binary.BigEndian.Uint16(data[*pos:]))
		*pos += 2
	case info == 26:
		if *pos+4 > len(data) {
			return 0, 0, fmt.Errorf("unexpected end of data")
		}
		value = uint64(binary.BigEndian.Uint32(data[*pos:]))
		*pos += 4
	case info == 27:
		if *pos+8 > len(data) {
			return 0, 0, fmt.Errorf("unexpected end of data")
		}
		value = binary.BigEndian.Uint64(data[*pos:])
		*pos += 8
	default:
		return 0, 0, fmt.Errorf("invalid CBOR additional info: %d", info)
	}

	return major, value, nil
}

// decodeBytes reads a CBOR byte string.
func decodeBytes(data []byte, pos *int) ([]byte, error) {
	major, length, err := decodeHead(data, pos)
	if err != nil {
		return nil, err
	}
	if major != cborBytes {
		return nil, fmt.Errorf("expected byte string, got major type %d", major>>5)
	}
	if *pos+int(length) > len(data) {
		return nil, fmt.Errorf("unexpected end of data")
	}
	result := make([]byte, length)
	copy(result, data[*pos:*pos+int(length)])
	*pos += int(length)
	return result, nil
}

// decodeText reads a CBOR text string.
func decodeText(data []byte, pos *int) (string, error) {
	major, length, err := decodeHead(data, pos)
	if err != nil {
		return "", err
	}
	if major != cborText {
		return "", fmt.Errorf("expected text string, got major type %d", major>>5)
	}
	if *pos+int(length) > len(data) {
		return "", fmt.Errorf("unexpected end of data")
	}
	result := string(data[*pos : *pos+int(length)])
	*pos += int(length)
	return result, nil
}

// DecodeReceipt decodes a CBOR-encoded receipt.
func DecodeReceipt(data []byte) (author []byte, schema string, refs [][]byte, payload, signature []byte, err error) {
	pos := 0

	// Expect map with 5 items
	major, count, err := decodeHead(data, &pos)
	if err != nil {
		return nil, "", nil, nil, nil, fmt.Errorf("%w: %v", ErrDecodingFailed, err)
	}
	if major != cborMap || count != 5 {
		return nil, "", nil, nil, nil, fmt.Errorf("%w: expected map with 5 items", ErrMalformedReceipt)
	}

	// Read key-value pairs in order
	for i := 0; i < 5; i++ {
		key, err := decodeText(data, &pos)
		if err != nil {
			return nil, "", nil, nil, nil, fmt.Errorf("%w: %v", ErrDecodingFailed, err)
		}

		expectedKey := canonicalKeys[i]
		if key != expectedKey {
			return nil, "", nil, nil, nil, fmt.Errorf("%w: expected key %q, got %q", ErrMalformedReceipt, expectedKey, key)
		}

		switch key {
		case "refs":
			major, refCount, err := decodeHead(data, &pos)
			if err != nil {
				return nil, "", nil, nil, nil, fmt.Errorf("%w: %v", ErrDecodingFailed, err)
			}
			if major != cborArray {
				return nil, "", nil, nil, nil, fmt.Errorf("%w: refs must be an array", ErrMalformedReceipt)
			}
			refs = make([][]byte, refCount)
			for j := uint64(0); j < refCount; j++ {
				ref, err := decodeBytes(data, &pos)
				if err != nil {
					return nil, "", nil, nil, nil, fmt.Errorf("%w: %v", ErrDecodingFailed, err)
				}
				if len(ref) != ReceiptIDSize {
					return nil, "", nil, nil, nil, fmt.Errorf("%w: ref must be %d bytes", ErrMalformedReceipt, ReceiptIDSize)
				}
				refs[j] = ref
			}

		case "author":
			author, err = decodeBytes(data, &pos)
			if err != nil {
				return nil, "", nil, nil, nil, fmt.Errorf("%w: %v", ErrDecodingFailed, err)
			}
			if len(author) != PublicKeySize {
				return nil, "", nil, nil, nil, fmt.Errorf("%w: author must be %d bytes", ErrMalformedReceipt, PublicKeySize)
			}

		case "schema":
			schema, err = decodeText(data, &pos)
			if err != nil {
				return nil, "", nil, nil, nil, fmt.Errorf("%w: %v", ErrDecodingFailed, err)
			}

		case "payload":
			payload, err = decodeBytes(data, &pos)
			if err != nil {
				return nil, "", nil, nil, nil, fmt.Errorf("%w: %v", ErrDecodingFailed, err)
			}

		case "signature":
			signature, err = decodeBytes(data, &pos)
			if err != nil {
				return nil, "", nil, nil, nil, fmt.Errorf("%w: %v", ErrDecodingFailed, err)
			}
			if len(signature) != SignatureSize {
				return nil, "", nil, nil, nil, fmt.Errorf("%w: signature must be %d bytes", ErrMalformedReceipt, SignatureSize)
			}
		}
	}

	if pos != len(data) {
		return nil, "", nil, nil, nil, fmt.Errorf("%w: trailing data", ErrMalformedReceipt)
	}

	return author, schema, refs, payload, signature, nil
}
