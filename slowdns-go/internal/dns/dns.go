// Package dns deals with encoding and decoding DNS wire format.
package dns

import (
	"bytes"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
)

// The maximum number of DNS name compression pointers we are willing to follow.
// Without something like this, infinite loops are possible.
const compressionPointerLimit = 10

var (
	// ErrZeroLengthLabel is the error returned for names that contain a
	// zero-length label, like "example..com".
	ErrZeroLengthLabel = errors.New("name contains a zero-length label")

	// ErrLabelTooLong is the error returned for labels that are longer than
	// 63 octets.
	ErrLabelTooLong = errors.New("name contains a label longer than 63 octets")

	// ErrNameTooLong is the error returned for names whose encoded
	// representation is longer than 255 octets.
	ErrNameTooLong = errors.New("name is longer than 255 octets")

	// ErrReservedLabelType is the error returned when reading a label type
	// prefix whose two most significant bits are not 00 or 11.
	ErrReservedLabelType = errors.New("reserved label type")

	// ErrTooManyPointers is the error returned when reading a compressed
	// name that has too many compression pointers.
	ErrTooManyPointers = errors.New("too many compression pointers")

	// ErrTrailingBytes is the error returned when bytes remain in the parse
	// buffer after parsing a message.
	ErrTrailingBytes = errors.New("trailing bytes after message")

	// ErrIntegerOverflow is the error returned when trying to encode an
	// integer greater than 65535 into a 16-bit field.
	ErrIntegerOverflow = errors.New("integer overflow")
)

const (
	// https://tools.ietf.org/html/rfc1035#section-3.2.2
	RRTypeTXT = 16
	// https://tools.ietf.org/html/rfc6891#section-6.1.1
	RRTypeOPT = 41

	// Tipe record tambahan yang dipakai SlowDNS (RFC 1035).
	RRTypeNS    = 2
	RRTypeCNAME = 5
	RRTypeNULL  = 10
	RRTypeMX    = 15
	RRTypeSRV   = 33
	// RFC 4034 (DNSSEC).
	RRTypeDNSKEY = 48
	// RFC 9460 (SVCB/HTTPS).
	RRTypeSVCB  = 64
	RRTypeHTTPS = 65
	// Tipe baru HTTP Custom 8.1.15 (SLOWDNS-DEEP-DIVE.md section 1-2):
	// BX = RR 40, HC = RR 61, LC = RR 32.
	RRTypeBX = 40
	RRTypeHC = 61
	RRTypeLC = 32

	// https://tools.ietf.org/html/rfc1035#section-3.2.4
	ClassIN = 1

	// https://tools.ietf.org/html/rfc1035#section-4.1.1
	RcodeNoError        = 0 // a.k.a. NOERROR
	RcodeFormatError    = 1 // a.k.a. FORMERR
	RcodeNameError      = 3 // a.k.a. NXDOMAIN
	RcodeNotImplemented = 4 // a.k.a. NOTIMPL
	// https://tools.ietf.org/html/rfc6891#section-9
	ExtendedRcodeBadVers = 16 // a.k.a. BADVERS
)

// Name represents a domain name, a sequence of labels each of which is 63
// octets or less in length.
//
// https://tools.ietf.org/html/rfc1035#section-3.1
type Name [][]byte

// NewName returns a Name from a slice of labels, after checking the labels for
// validity. Does not include a zero-length label at the end of the slice.
func NewName(labels [][]byte) (Name, error) {
	name := Name(labels)
	// https://tools.ietf.org/html/rfc1035#section-2.3.4
	// Various objects and parameters in the DNS have size limits.
	//   labels          63 octets or less
	//   names           255 octets or less
	for _, label := range labels {
		if len(label) == 0 {
			return nil, ErrZeroLengthLabel
		}
		if len(label) > 63 {
			return nil, ErrLabelTooLong
		}
	}
	// Check the total length.
	builder := newMessageBuilder()
	builder.WriteName(name)
	if len(builder.Bytes()) > 255 {
		return nil, ErrNameTooLong
	}
	return name, nil
}

// ParseName returns a new Name from a string of labels separated by dots, after
// checking the name for validity. A single dot at the end of the string is
// ignored.
func ParseName(s string) (Name, error) {
	b := bytes.TrimSuffix([]byte(s), []byte("."))
	if len(b) == 0 {
		// bytes.Split(b, ".") would return [""] in this case
		return NewName([][]byte{})
	} else {
		return NewName(bytes.Split(b, []byte(".")))
	}
}

// String returns a reversible string representation of name. Labels are
// separated by dots, and any bytes in a label that are outside the set
// [0-9A-Za-z-] are replaced with a \xXX hex escape sequence.
func (name Name) String() string {
	if len(name) == 0 {
		return "."
	}

	var buf strings.Builder
	for i, label := range name {
		if i > 0 {
			buf.WriteByte('.')
		}
		for _, b := range label {
			if b == '-' ||
				('0' <= b && b <= '9') ||
				('A' <= b && b <= 'Z') ||
				('a' <= b && b <= 'z') {
				buf.WriteByte(b)
			} else {
				fmt.Fprintf(&buf, "\\x%02x", b)
			}
		}
	}
	return buf.String()
}

// TrimSuffix returns a Name with the given suffix removed, if it was present.
// The second return value indicates whether the suffix was present. If the
// suffix was not present, the first return value is nil.
func (name Name) TrimSuffix(suffix Name) (Name, bool) {
	if len(name) < len(suffix) {
		return nil, false
	}
	split := len(name) - len(suffix)
	fore, aft := name[:split], name[split:]
	for i := 0; i < len(aft); i++ {
		if !bytes.Equal(bytes.ToLower(aft[i]), bytes.ToLower(suffix[i])) {
			return nil, false
		}
	}
	return fore, true
}

// Message represents a DNS message.
//
// https://tools.ietf.org/html/rfc1035#section-4.1
type Message struct {
	ID    uint16
	Flags uint16

	Question   []Question
	Answer     []RR
	Authority  []RR
	Additional []RR
}

// Opcode extracts the OPCODE part of the Flags field.
//
// https://tools.ietf.org/html/rfc1035#section-4.1.1
func (message *Message) Opcode() uint16 {
	return (message.Flags >> 11) & 0xf
}

// Rcode extracts the RCODE part of the Flags field.
//
// https://tools.ietf.org/html/rfc1035#section-4.1.1
func (message *Message) Rcode() uint16 {
	return message.Flags & 0x000f
}

// Question represents an entry in the question section of a message.
//
// https://tools.ietf.org/html/rfc1035#section-4.1.2
type Question struct {
	Name  Name
	Type  uint16
	Class uint16
}

// RR represents a resource record.
//
// https://tools.ietf.org/html/rfc1035#section-4.1.3
type RR struct {
	Name  Name
	Type  uint16
	Class uint16
	TTL   uint32
	Data  []byte
}

// readName parses a DNS name from r. It leaves r positioned just after the
// parsed name.
func readName(r io.ReadSeeker) (Name, error) {
	var labels [][]byte
	// We limit the number of compression pointers we are willing to follow.
	numPointers := 0
	// If we followed any compression pointers, we must finally seek to just
	// past the first pointer.
	var seekTo int64
loop:
	for {
		var labelType byte
		err := binary.Read(r, binary.BigEndian, &labelType)
		if err != nil {
			return nil, err
		}

		switch labelType & 0xc0 {
		case 0x00:
			// This is an ordinary label.
			// https://tools.ietf.org/html/rfc1035#section-3.1
			length := int(labelType & 0x3f)
			if length == 0 {
				break loop
			}
			label := make([]byte, length)
			_, err := io.ReadFull(r, label)
			if err != nil {
				return nil, err
			}
			labels = append(labels, label)
		case 0xc0:
			// This is a compression pointer.
			// https://tools.ietf.org/html/rfc1035#section-4.1.4
			upper := labelType & 0x3f
			var lower byte
			err := binary.Read(r, binary.BigEndian, &lower)
			if err != nil {
				return nil, err
			}
			offset := (uint16(upper) << 8) | uint16(lower)

			if numPointers == 0 {
				// The first time we encounter a pointer,
				// remember our position so we can seek back to
				// it when done.
				seekTo, err = r.Seek(0, io.SeekCurrent)
				if err != nil {
					return nil, err
				}
			}
			numPointers++
			if numPointers > compressionPointerLimit {
				return nil, ErrTooManyPointers
			}

			// Follow the pointer and continue.
			_, err = r.Seek(int64(offset), io.SeekStart)
			if err != nil {
				return nil, err
			}
		default:
			// "The 10 and 01 combinations are reserved for future
			// use."
			return nil, ErrReservedLabelType
		}
	}
	// If we followed any pointers, then seek back to just after the first
	// one.
	if numPointers > 0 {
		_, err := r.Seek(seekTo, io.SeekStart)
		if err != nil {
			return nil, err
		}
	}
	return NewName(labels)
}

// readQuestion parses one entry from the Question section. It leaves r
// positioned just after the parsed entry.
//
// https://tools.ietf.org/html/rfc1035#section-4.1.2
func readQuestion(r io.ReadSeeker) (Question, error) {
	var question Question
	var err error
	question.Name, err = readName(r)
	if err != nil {
		return question, err
	}
	for _, ptr := range []*uint16{&question.Type, &question.Class} {
		err := binary.Read(r, binary.BigEndian, ptr)
		if err != nil {
			return question, err
		}
	}

	return question, nil
}

// readRR parses one resource record. It leaves r positioned just after the
// parsed resource record.
//
// https://tools.ietf.org/html/rfc1035#section-4.1.3
func readRR(r io.ReadSeeker) (RR, error) {
	var rr RR
	var err error
	rr.Name, err = readName(r)
	if err != nil {
		return rr, err
	}
	for _, ptr := range []*uint16{&rr.Type, &rr.Class} {
		err := binary.Read(r, binary.BigEndian, ptr)
		if err != nil {
			return rr, err
		}
	}
	err = binary.Read(r, binary.BigEndian, &rr.TTL)
	if err != nil {
		return rr, err
	}
	var rdLength uint16
	err = binary.Read(r, binary.BigEndian, &rdLength)
	if err != nil {
		return rr, err
	}
	rr.Data = make([]byte, rdLength)
	_, err = io.ReadFull(r, rr.Data)
	if err != nil {
		return rr, err
	}

	return rr, nil
}

// readMessage parses a complete DNS message. It leaves r positioned just after
// the parsed message.
func readMessage(r io.ReadSeeker) (Message, error) {
	var message Message

	// Header section
	// https://tools.ietf.org/html/rfc1035#section-4.1.1
	var qdCount, anCount, nsCount, arCount uint16
	for _, ptr := range []*uint16{
		&message.ID, &message.Flags,
		&qdCount, &anCount, &nsCount, &arCount,
	} {
		err := binary.Read(r, binary.BigEndian, ptr)
		if err != nil {
			return message, err
		}
	}

	// Question section
	// https://tools.ietf.org/html/rfc1035#section-4.1.2
	for i := 0; i < int(qdCount); i++ {
		question, err := readQuestion(r)
		if err != nil {
			return message, err
		}
		message.Question = append(message.Question, question)
	}

	// Answer, Authority, and Additional sections
	// https://tools.ietf.org/html/rfc1035#section-4.1.3
	for _, rec := range []struct {
		ptr   *[]RR
		count uint16
	}{
		{&message.Answer, anCount},
		{&message.Authority, nsCount},
		{&message.Additional, arCount},
	} {
		for i := 0; i < int(rec.count); i++ {
			rr, err := readRR(r)
			if err != nil {
				return message, err
			}
			*rec.ptr = append(*rec.ptr, rr)
		}
	}

	return message, nil
}

// MessageFromWireFormat parses a message from buf and returns a Message object.
// It returns ErrTrailingBytes if there are bytes remaining in buf after parsing
// is done.
func MessageFromWireFormat(buf []byte) (Message, error) {
	r := bytes.NewReader(buf)
	message, err := readMessage(r)
	if err == io.EOF {
		err = io.ErrUnexpectedEOF
	} else if err == nil {
		// Check for trailing bytes.
		_, err = r.ReadByte()
		if err == io.EOF {
			err = nil
		} else if err == nil {
			err = ErrTrailingBytes
		}
	}
	return message, err
}

// messageBuilder manages the state of serializing a DNS message. Its main
// function is to keep track of names already written for the purpose of name
// compression.
type messageBuilder struct {
	w         bytes.Buffer
	nameCache map[string]int
}

// newMessageBuilder creates a new messageBuilder with an empty name cache.
func newMessageBuilder() *messageBuilder {
	return &messageBuilder{
		nameCache: make(map[string]int),
	}
}

// Bytes returns the serialized DNS message as a slice of bytes.
func (builder *messageBuilder) Bytes() []byte {
	return builder.w.Bytes()
}

// WriteName appends name to the in-progress messageBuilder, employing
// compression pointers to previously written names if possible.
func (builder *messageBuilder) WriteName(name Name) {
	// https://tools.ietf.org/html/rfc1035#section-3.1
	for i := range name {
		// Has this suffix already been encoded in the message?
		if ptr, ok := builder.nameCache[name[i:].String()]; ok && ptr&0x3fff == ptr {
			// If so, we can write a compression pointer.
			binary.Write(&builder.w, binary.BigEndian, uint16(0xc000|ptr))
			return
		}
		// Not cached; we must encode this label verbatim. Store a cache
		// entry pointing to the beginning of it.
		builder.nameCache[name[i:].String()] = builder.w.Len()
		length := len(name[i])
		if length == 0 || length > 63 {
			panic(length)
		}
		builder.w.WriteByte(byte(length))
		builder.w.Write(name[i])
	}
	builder.w.WriteByte(0)
}

// WriteQuestion appends a Question section entry to the in-progress
// messageBuilder.
func (builder *messageBuilder) WriteQuestion(question *Question) {
	// https://tools.ietf.org/html/rfc1035#section-4.1.2
	builder.WriteName(question.Name)
	binary.Write(&builder.w, binary.BigEndian, question.Type)
	binary.Write(&builder.w, binary.BigEndian, question.Class)
}

// WriteRR appends a resource record to the in-progress messageBuilder. It
// returns ErrIntegerOverflow if the length of rr.Data does not fit in 16 bits.
func (builder *messageBuilder) WriteRR(rr *RR) error {
	// https://tools.ietf.org/html/rfc1035#section-4.1.3
	builder.WriteName(rr.Name)
	binary.Write(&builder.w, binary.BigEndian, rr.Type)
	binary.Write(&builder.w, binary.BigEndian, rr.Class)
	binary.Write(&builder.w, binary.BigEndian, rr.TTL)
	rdLength := uint16(len(rr.Data))
	if int(rdLength) != len(rr.Data) {
		return ErrIntegerOverflow
	}
	binary.Write(&builder.w, binary.BigEndian, rdLength)
	builder.w.Write(rr.Data)
	return nil
}

// WriteMessage appends a complete DNS message to the in-progress
// messageBuilder. It returns ErrIntegerOverflow if the number of entries in any
// section, or the length of the data in any resource record, does not fit in 16
// bits.
func (builder *messageBuilder) WriteMessage(message *Message) error {
	// Header section
	// https://tools.ietf.org/html/rfc1035#section-4.1.1
	binary.Write(&builder.w, binary.BigEndian, message.ID)
	binary.Write(&builder.w, binary.BigEndian, message.Flags)
	for _, count := range []int{
		len(message.Question),
		len(message.Answer),
		len(message.Authority),
		len(message.Additional),
	} {
		count16 := uint16(count)
		if int(count16) != count {
			return ErrIntegerOverflow
		}
		binary.Write(&builder.w, binary.BigEndian, count16)
	}

	// Question section
	// https://tools.ietf.org/html/rfc1035#section-4.1.2
	for _, question := range message.Question {
		builder.WriteQuestion(&question)
	}

	// Answer, Authority, and Additional sections
	// https://tools.ietf.org/html/rfc1035#section-4.1.3
	for _, rrs := range [][]RR{message.Answer, message.Authority, message.Additional} {
		for _, rr := range rrs {
			err := builder.WriteRR(&rr)
			if err != nil {
				return err
			}
		}
	}

	return nil
}

// WireFormat encodes a Message as a slice of bytes in DNS wire format. It
// returns ErrIntegerOverflow if the number of entries in any section, or the
// length of the data in any resource record, does not fit in 16 bits.
func (message *Message) WireFormat() ([]byte, error) {
	builder := newMessageBuilder()
	err := builder.WriteMessage(message)
	if err != nil {
		return nil, err
	}
	return builder.Bytes(), nil
}

// DecodeRDataTXT decodes TXT-DATA (as found in the RDATA for a resource record
// with TYPE=TXT) as a raw byte slice, by concatenating all the
// <character-string>s it contains.
//
// https://tools.ietf.org/html/rfc1035#section-3.3.14
func DecodeRDataTXT(p []byte) ([]byte, error) {
	var buf bytes.Buffer
	for {
		if len(p) == 0 {
			return nil, io.ErrUnexpectedEOF
		}
		n := int(p[0])
		p = p[1:]
		if len(p) < n {
			return nil, io.ErrUnexpectedEOF
		}
		buf.Write(p[:n])
		p = p[n:]
		if len(p) == 0 {
			break
		}
	}
	return buf.Bytes(), nil
}

// EncodeRDataTXT encodes a slice of bytes as TXT-DATA, as appropriate for the
// RDATA of a resource record with TYPE=TXT. No length restriction is enforced
// here; that must be checked at a higher level.
//
// https://tools.ietf.org/html/rfc1035#section-3.3.14
func EncodeRDataTXT(p []byte) []byte {
	// https://tools.ietf.org/html/rfc1035#section-3.3
	// https://tools.ietf.org/html/rfc1035#section-3.3.14
	// TXT data is a sequence of one or more <character-string>s, where
	// <character-string> is a length octet followed by that number of
	// octets.
	var buf bytes.Buffer
	for len(p) > 255 {
		buf.WriteByte(255)
		buf.Write(p[:255])
		p = p[255:]
	}
	// Must write here, even if len(p) == 0, because it's "*one or more*
	// <character-string>s".
	buf.WriteByte(byte(len(p)))
	buf.Write(p)
	return buf.Bytes()
}

// ---------------------------------------------------------------------------
// Tambahan porting HTTP Custom 8.1.15 (SLOWDNS-DIFF.md D1/D10/D12;
// tahap 2: SLOWDNS-DEEP-DIVE.md section 1-2, 9.2).
//
// API di bawah ini mengikuti nama/simbol hasil bedah libaio.so
// (dns.Limits, PayloadType, DecodePayload, DecodeAnswers, CompactRecord,
// EncodeCompactUpload, UsesCompactUpload, ResponseCapacity, NameWireSize,
// decoder BX/CNAME/DNSKEY/ServiceBinding). Isi tiap decoder ditulis sendiri
// dari spesifikasi di laporan bedah + RFC yang relevan - BUKAN salinan kode
// hasil decompile ePro. Format wire BX/FT/RX/VX kini TERBUKTI (deep dive
// section 1-2); yang masih belum terbukti (alfabet base64 compact, arti
// harfiah singkatan BX/HC/LC/TU, dst.) ditandai di komentar masing-masing.
// ---------------------------------------------------------------------------

// Limits membatasi ukuran nama dan respons DNS yang dipakai satu sesi.
type Limits struct {
	// NameSize: panjang maksimum QNAME dalam byte (0 = default).
	NameSize int
	// ReceiveSize: ukuran maksimum respons UDP dalam byte (0 = default).
	ReceiveSize int
	// Token: penanda bebas untuk mengikat satu hasil kalibrasi ke satu
	// pasangan (resolver, domain); tidak memengaruhi wire format.
	Token string
}

// Validate memeriksa rentang Limits. Nilai 0 berarti "pakai default".
func (l Limits) Validate() error {
	if l.NameSize != 0 && (l.NameSize < 64 || l.NameSize > 255) {
		return fmt.Errorf("NameSize harus 0 atau 64–255 byte, dapat %d", l.NameSize)
	}
	if l.ReceiveSize != 0 && (l.ReceiveSize < 512 || l.ReceiveSize > 4096) {
		return fmt.Errorf("ReceiveSize harus 0 atau 512–4096 byte, dapat %d", l.ReceiveSize)
	}
	return nil
}

// PayloadType adalah jenis muatan tunnel yang dibawa satu record DNS.
type PayloadType string

// Jenis muatan yang formatnya diketahui (cukup untuk didekode di sini).
const (
	PayloadTypeTXT    PayloadType = "TXT"
	PayloadTypeNULL   PayloadType = "NULL"
	PayloadTypeST     PayloadType = "ST"
	PayloadTypeCNAME  PayloadType = "CNAME"
	PayloadTypeMX     PayloadType = "MX"
	PayloadTypeNS     PayloadType = "NS"
	PayloadTypeSRV    PayloadType = "SRV"
	PayloadTypeDNSKEY PayloadType = "DNSKEY"
	PayloadTypeSVCB   PayloadType = "SVCB"
	PayloadTypeHTTPS  PayloadType = "HTTPS"
	PayloadTypeBX     PayloadType = "BX"
	PayloadTypeFT     PayloadType = "FT"
	PayloadTypeRX     PayloadType = "RX"
	PayloadTypeVX     PayloadType = "VX"
	PayloadTypeHC     PayloadType = "HC"
	PayloadTypeLC     PayloadType = "LC"
	PayloadTypeTU     PayloadType = "TU"
	// Varian compact-upload (kode internal, bukan nama UI).
	PayloadTypeCompactNULL PayloadType = "NULL-compact"
	PayloadTypeCompactFT   PayloadType = "FT-compact"
)

// Kode internal jenis muatan (SLOWDNS-DEEP-DIVE.md section 1.1). Kode
// 0xFF00, 0xFF0A, 0xFF10, dan 0xFF12 adalah kode internal kustom, bukan
// nomor RR DNS sungguhan.
const (
	// PayloadCodeAuto adalah mode otomatis (kalibrasi memilih tipenya).
	PayloadCodeAuto uint16 = 0
	// Kode-kode berikut sama dengan nomor RR-nya di kawat.
	PayloadCodeNS    uint16 = 2
	PayloadCodeCNAME uint16 = 5
	PayloadCodeNULL  uint16 = 10
	PayloadCodeMX    uint16 = 15
	PayloadCodeTXT   uint16 = 16
	PayloadCodeLC    uint16 = 32
	PayloadCodeSRV   uint16 = 33
	PayloadCodeBX    uint16 = 40
	PayloadCodeFT    uint16 = 48
	PayloadCodeHC    uint16 = 61
	PayloadCodeVX    uint16 = 64
	PayloadCodeRX    uint16 = 65
	// PayloadCodeTU adalah kode internal TU (0xFF00), bukan RR sungguhan.
	PayloadCodeTU uint16 = 0xFF00
	// PayloadCodeCompactNULL adalah varian compact-upload dari NULL.
	PayloadCodeCompactNULL uint16 = 0xFF0A
	// PayloadCodeShortTXT adalah ST (Short TXT), kawat TXT 16.
	PayloadCodeShortTXT uint16 = 0xFF10
	// PayloadCodeCompactFT adalah varian compact-upload dari FT/DNSKEY.
	PayloadCodeCompactFT uint16 = 0xFF12
)

// ParsePayloadType mengenali nama jenis muatan dari UI dan mengembalikan
// kode internalnya (SLOWDNS-DEEP-DIVE.md section 1.1). Angka "9" tidak
// punya case dan ditolak; string tak dikenal mengembalikan error
// `unsupported DNS payload type %q`.
func ParsePayloadType(s string) (uint16, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "auto":
		return PayloadCodeAuto, nil
	case "txt":
		return PayloadCodeTXT, nil
	case "txt-short", "st", "short txt", "short_txt", "7":
		return PayloadCodeShortTXT, nil
	case "mx":
		return PayloadCodeMX, nil
	case "ns":
		return PayloadCodeNS, nil
	case "srv":
		return PayloadCodeSRV, nil
	case "null":
		return PayloadCodeNULL, nil
	case "cname":
		return PayloadCodeCNAME, nil
	case "ft", "dnskey", "8":
		return PayloadCodeFT, nil
	case "rx", "https", "10":
		return PayloadCodeRX, nil
	case "vx", "svcb", "11":
		return PayloadCodeVX, nil
	case "tu", "12":
		return PayloadCodeTU, nil
	case "hc", "13":
		return PayloadCodeHC, nil
	case "bx", "14":
		return PayloadCodeBX, nil
	case "lc", "15":
		return PayloadCodeLC, nil
	}
	return 0, fmt.Errorf("unsupported DNS payload type %q", s)
}

// PayloadTypeName mengembalikan nama jenis muatan.
func PayloadTypeName(t PayloadType) string {
	return string(t)
}

// WireType mengembalikan nomor tipe RR di kawat untuk satu jenis muatan.
// ST memakai kawat TXT (16) dengan mode ST di sisi pengirim; TU bukan RR
// sungguhan sehingga mengembalikan 0 (pemanggil harus menormalisasi TU
// sebelum query dikirim, mis. ke NULL + jalur compact).
func WireType(t PayloadType) uint16 {
	switch t {
	case PayloadTypeNS:
		return RRTypeNS
	case PayloadTypeCNAME:
		return RRTypeCNAME
	case PayloadTypeNULL, PayloadTypeCompactNULL:
		return RRTypeNULL
	case PayloadTypeMX:
		return RRTypeMX
	case PayloadTypeTXT, PayloadTypeST:
		return RRTypeTXT
	case PayloadTypeSRV:
		return RRTypeSRV
	case PayloadTypeDNSKEY, PayloadTypeFT, PayloadTypeCompactFT:
		return RRTypeDNSKEY
	case PayloadTypeSVCB, PayloadTypeVX:
		return RRTypeSVCB
	case PayloadTypeHTTPS, PayloadTypeRX:
		return RRTypeHTTPS
	case PayloadTypeBX:
		return RRTypeBX
	case PayloadTypeHC:
		return RRTypeHC
	case PayloadTypeLC:
		return RRTypeLC
	case PayloadTypeTU:
		return 0
	}
	return 0
}

// WireTypeCode menormalisasi satu kode internal (hasil ParsePayloadType)
// ke QTYPE wire: 0xFF10 -> 16, 0xFF0A -> 10, 0xFF12 -> 48; 0xFF00 (TU)
// mengembalikan 0 karena TU bukan RR sungguhan dan harus dinormalisasi
// pemanggil sebelum query dikirim; kode lain identitas.
func WireTypeCode(code uint16) uint16 {
	switch code {
	case PayloadCodeShortTXT:
		return RRTypeTXT
	case PayloadCodeCompactNULL:
		return RRTypeNULL
	case PayloadCodeCompactFT:
		return RRTypeDNSKEY
	case PayloadCodeTU:
		return 0
	default:
		return code
	}
}

// IsServiceBindingRecord melaporkan apakah nomor tipe RR adalah SVCB/HTTPS
// (RFC 9460).
func IsServiceBindingRecord(rrtype uint16) bool {
	return rrtype == RRTypeSVCB || rrtype == RRTypeHTTPS
}

// splitPackets memecah muatan menjadi paket ber-prefiks panjang 2 byte
// (big-endian) — format downstream dnstt/SlowDNS.
func splitPackets(payload []byte) [][]byte {
	var out [][]byte
	r := bytes.NewReader(payload)
	for {
		var n uint16
		if err := binary.Read(r, binary.BigEndian, &n); err != nil {
			break
		}
		p := make([]byte, n)
		if _, err := io.ReadFull(r, p); err != nil {
			break
		}
		out = append(out, p)
	}
	return out
}

// readNameLabels membaca nama DNS tak-terkompresi dari RDATA. Pointer
// kompresi tidak didukung (server dnstt/ePro menulis nama apa adanya).
func readNameLabels(rdata []byte) ([][]byte, bool) {
	var labels [][]byte
	i := 0
	for i < len(rdata) {
		n := int(rdata[i])
		i++
		if n == 0 {
			return labels, true
		}
		if n&0xC0 != 0 {
			return nil, false
		}
		if i+n > len(rdata) {
			return nil, false
		}
		labels = append(labels, rdata[i:i+n])
		i += n
	}
	return nil, false
}

// base32NoPadding adalah pengodean dnstt: base32 tanpa padding, huruf besar
// saat decode (label di kawat ditulis huruf kecil).
var base32NoPadding = base32.StdEncoding.WithPadding(base32.NoPadding)

// decodeCNAMEPayload mengambil muatan tunnel dari nama yang disisipkan di
// RDATA (mode CNAME/MX/NS/SRV): label base32 sebelum domain tunnel digabung,
// didekode base32, lalu dikembalikan apa adanya (masih ber-prefiks panjang;
// pemecahannya urusan pemanggil).
func decodeCNAMEPayload(rdata []byte, domain Name) ([]byte, error) {
	labels, ok := readNameLabels(rdata)
	if !ok {
		return nil, errors.New("invalid CNAME RDLENGTH")
	}
	if len(labels) < len(domain) {
		return nil, errors.New("invalid CNAME RDLENGTH")
	}
	tail := labels[len(labels)-len(domain):]
	for i := range tail {
		if !bytes.Equal(bytes.ToLower(tail[i]), bytes.ToLower(domain[i])) {
			return nil, errors.New("nama CNAME bukan milik domain tunnel")
		}
	}
	var cat []byte
	for _, l := range labels[:len(labels)-len(domain)] {
		cat = append(cat, l...)
	}
	decoded, err := base32NoPadding.DecodeString(strings.ToUpper(string(cat)))
	if err != nil {
		return nil, err
	}
	return decoded, nil
}

// ftMagic adalah 24 byte pertama RDATA FT/DNSKEY yang wajib cocok
// (SLOWDNS-DEEP-DIVE.md section 2.6): flags + protocol + algorithm +
// nama "dnskey.eprodev.org" dalam format label DNS.
var ftMagic = []byte("\x00\x00\x03\xfd\x06dnskey\x07eprodev\x03org\x00")

// decodeDNSKEYPayload mengambil muatan FT dari RDATA DNSKEY (48): 24 byte
// pertama harus persis ftMagic; cocok -> muatan = RDATA[24:], tidak cocok
// -> error `invalid FT tunnel data`. Format ini TERBUKTI dari bedah
// libaio.so dan menggantikan interpretasi RFC 4034 tahap 1 (public key
// sebagai muatan) - server lama yang memakai DNSKEY polos tidak lagi
// didukung di jalur ini.
func decodeDNSKEYPayload(rdata []byte) ([]byte, error) {
	if len(rdata) < len(ftMagic) || !bytes.Equal(rdata[:len(ftMagic)], ftMagic) {
		return nil, errors.New("invalid FT tunnel data")
	}
	out := make([]byte, len(rdata)-len(ftMagic))
	copy(out, rdata[len(ftMagic):])
	return out, nil
}

// DecodeFTPayload adalah versi ekspor dari decodeDNSKEYPayload (diekspos
// agar bisa dipakai dan diuji dari paket slowdns).
func DecodeFTPayload(rdata []byte) ([]byte, error) {
	return decodeDNSKEYPayload(rdata)
}

// decodeLogf mencatat RDATA service-binding yang gagal cek ketat (fix2).
// Didaftarkan lewat SetDecodeLogFunc; nil = diam.
var decodeLogf func(string, ...interface{})

// SetDecodeLogFunc mendaftarkan fungsi log untuk decoder (dipakai slowdns
// agar RDATA yang ditolak cek ketat muncul di tab LOG beserta buktinya).
func SetDecodeLogFunc(f func(string, ...interface{})) {
	decodeLogf = f
}

// serviceBindingTypeName mengembalikan nama tampilan untuk tipe RR 64/65.
func serviceBindingTypeName(t uint16) string {
	if t == RRTypeSVCB {
		return "SVCB"
	}
	return "HTTPS"
}

// logRejectedServiceBinding mencatat satu RDATA yang gagal cek ketat:
// tipe record, panjang total, field panjang u16[5:7] vs len-7 yang
// diharapkan (membedakan truncation di path vs SVCB RFC 9460 asli), dan
// ~64 byte pertama sebagai hex. Dipanggil sebelum fallback mentah,
// supaya format asli server terlihat di LOG.
func logRejectedServiceBinding(rrType uint16, rdata []byte) {
	if decodeLogf == nil {
		return
	}
	preview := rdata
	if len(preview) > 64 {
		preview = preview[:64]
	}
	hdrLen := -1
	if len(rdata) >= 7 {
		hdrLen = int(binary.BigEndian.Uint16(rdata[5:7]))
	}
	decodeLogf("SlowDNS: RDATA %s tidak lolos header ketat, pakai mentah • len=%d • u16=%d • want=%d • hex=%s", serviceBindingTypeName(rrType), len(rdata), hdrLen, len(rdata)-7, hex.EncodeToString(preview))
}

// decodeServiceBindingPayload mengambil muatan dari RDATA SVCB/HTTPS
// (64/65) ala ePro (SLOWDNS-DEEP-DIVE.md section 1.2): header 8 byte
// ketat - byte[0:4] harus 0x00000100, byte[4] harus 0x00, u16 big-endian
// byte[5:7] harus == len(RDATA)-7, byte[7] harus 0x01, dan len(RDATA)-8
// harus <= 65527. Lolos -> muatan = RDATA[8:]; gagal -> error
// `invalid service binding tunnel data`. Ini BUKAN parsing SVCB RFC 9460
// biasa (tahap 1): server ePro memakai struktur SVCB/HTTPS sebagai wadah
// header 8 byte + payload mentah.
func decodeServiceBindingPayload(rdata []byte) ([]byte, error) {
	if len(rdata) < 8 {
		return nil, errors.New("invalid service binding tunnel data")
	}
	if binary.BigEndian.Uint32(rdata[0:4]) != 0x00000100 {
		return nil, errors.New("invalid service binding tunnel data")
	}
	if rdata[4] != 0x00 {
		return nil, errors.New("invalid service binding tunnel data")
	}
	if int(binary.BigEndian.Uint16(rdata[5:7])) != len(rdata)-7 {
		return nil, errors.New("invalid service binding tunnel data")
	}
	if rdata[7] != 0x01 {
		return nil, errors.New("invalid service binding tunnel data")
	}
	if len(rdata)-8 > 65527 {
		return nil, errors.New("invalid service binding tunnel data")
	}
	out := make([]byte, len(rdata)-8)
	copy(out, rdata[8:])
	return out, nil
}

// DecodeServiceBindingPayload adalah versi ekspor dari
// decodeServiceBindingPayload (diekspos agar bisa dipakai dan diuji dari
// paket slowdns).
func DecodeServiceBindingPayload(rdata []byte) ([]byte, error) {
	return decodeServiceBindingPayload(rdata)
}

// bxMagic adalah 44 byte pertama RDATA BX yang wajib cocok
// (SLOWDNS-DEEP-DIVE.md section 2.1): 1 + 1 + 38 + 4 = 44 byte.
var bxMagic = []byte("A\x03Content-Type: application/octet-stream\r\n\r\n")

// decodeBXPayload mengambil muatan BX dari RDATA (RR 40): RDATA harus
// 44..65535 byte dan 44 byte pertamanya harus persis bxMagic; cocok ->
// muatan = RDATA[44:], tidak cocok -> error `invalid BX tunnel data`.
// Format ini TERBUKTI dari bedah libaio.so dan menggantikan best-effort
// tahap 1 (coba paket mentah / TXT di dalamnya).
func decodeBXPayload(rdata []byte) ([]byte, error) {
	if len(rdata) < len(bxMagic) || len(rdata) > 65535 {
		return nil, errors.New("invalid BX tunnel data")
	}
	if !bytes.Equal(rdata[:len(bxMagic)], bxMagic) {
		return nil, errors.New("invalid BX tunnel data")
	}
	out := make([]byte, len(rdata)-len(bxMagic))
	copy(out, rdata[len(bxMagic):])
	return out, nil
}

// DecodeBXPayload adalah versi ekspor dari decodeBXPayload (diekspos agar
// bisa dipakai dan diuji dari paket slowdns; di ePro bernama
// decodeBXPayload).
func DecodeBXPayload(rdata []byte) ([]byte, error) {
	return decodeBXPayload(rdata)
}

// DecodePayload mengekstrak muatan tunnel mentah dari satu RR jawaban.
// Untuk TXT/NULL hasilnya adalah aliran byte yang masih ber-prefiks
// panjang; untuk BX/FT/SVCB/HTTPS hasilnya muatan setelah magic/header
// dilepas; untuk HC/LC hasilnya RDATA apa adanya (raw passthrough).
// Tipe pembawa-nama (CNAME/MX/NS/SRV) butuh domain untuk memisahkan label
// muatan dari domain tunnel, jadi DecodePayload mengembalikan error untuk
// ketiganya - pakai DecodeAnswers yang membawa domain.
func DecodePayload(rr RR) ([]byte, error) {
	switch rr.Type {
	case RRTypeTXT:
		return DecodeRDataTXT(rr.Data)
	case RRTypeNULL:
		// RDATA NULL adalah oktet mentah. Bila bukan rangkaian paket,
		// coba pengodean TXT di dalam NULL; bila tetap tidak cocok,
		// kembalikan mentah dan biarkan pemanggil memutuskan.
		if len(splitPackets(rr.Data)) > 0 {
			return rr.Data, nil
		}
		if payload, err := DecodeRDataTXT(rr.Data); err == nil && len(splitPackets(payload)) > 0 {
			return payload, nil
		}
		return rr.Data, nil
	case RRTypeCNAME, RRTypeNS, RRTypeMX, RRTypeSRV:
		return nil, errors.New("muatan pembawa-nama butuh domain: pakai DecodeAnswers")
	case RRTypeDNSKEY:
		return decodeDNSKEYPayload(rr.Data)
	case RRTypeSVCB, RRTypeHTTPS:
		payload, err := decodeServiceBindingPayload(rr.Data)
		if err == nil {
			return payload, nil
		}
		// Cek ketat gagal (fix2): catat RDATA-nya lalu pakai seluruh
		// RDATA sebagai payload mentah. Server ini mengirim jawaban
		// yang tidak cocok header 8 byte hasil RE (HC 8.1.15 Patch 1);
		// bila isinya byte terowongan mentah, fallback ini langsung
		// konek — bila ternyata record HTTPS standar, byte yang
		// ter-log membuktikan format aslinya.
		logRejectedServiceBinding(rr.Type, rr.Data)
		out := make([]byte, len(rr.Data))
		copy(out, rr.Data)
		return out, nil
	case RRTypeBX:
		return decodeBXPayload(rr.Data)
	case RRTypeHC, RRTypeLC:
		// HC/LC: raw passthrough, RDATA disalin apa adanya
		// (SLOWDNS-DEEP-DIVE.md section 2.2-2.3). Tidak ada magic
		// atau header khusus yang diperiksa.
		out := make([]byte, len(rr.Data))
		copy(out, rr.Data)
		return out, nil
	default:
		return nil, fmt.Errorf("tipe RR %d tidak didukung", rr.Type)
	}
}

// DecodeAnswers mengekstrak semua paket downstream dari satu pesan jawaban
// DNS. Hanya record yang namanya berakhiran domain tunnel yang dipakai.
// Tipe pembawa-nama (CNAME/MX/NS/SRV) diurai dengan domain; DNSKEY dan
// SVCB/HTTPS dikembalikan sebagai satu paket per record karena muatannya
// bukan aliran paket ber-prefiks panjang; BX/HC/LC dipecah menjadi paket
// ber-prefiks panjang seperti TXT/NULL (asumsi framing downstream dnstt -
// belum terbukti runtime untuk ketiga tipe ini).
func DecodeAnswers(msg *Message, domain Name) ([][]byte, error) {
	if msg == nil {
		return nil, errors.New("pesan DNS nil")
	}
	var packets [][]byte
	for _, answer := range msg.Answer {
		if _, ok := answer.Name.TrimSuffix(domain); !ok {
			continue
		}
		switch answer.Type {
		case RRTypeCNAME, RRTypeNS:
			payload, err := decodeCNAMEPayload(answer.Data, domain)
			if err != nil {
				continue
			}
			packets = append(packets, splitPackets(payload)...)
		case RRTypeMX:
			if len(answer.Data) <= 2 {
				continue
			}
			payload, err := decodeCNAMEPayload(answer.Data[2:], domain)
			if err != nil {
				continue
			}
			packets = append(packets, splitPackets(payload)...)
		case RRTypeSRV:
			if len(answer.Data) <= 6 {
				continue
			}
			payload, err := decodeCNAMEPayload(answer.Data[6:], domain)
			if err != nil {
				continue
			}
			packets = append(packets, splitPackets(payload)...)
		case RRTypeDNSKEY, RRTypeSVCB, RRTypeHTTPS:
			payload, err := DecodePayload(answer)
			if err != nil || len(payload) == 0 {
				continue
			}
			packets = append(packets, payload)
		case RRTypeBX, RRTypeHC, RRTypeLC:
			// BX/HC/LC: decoder mengembalikan aliran byte mentah
			// (setelah magic BX dilepas / passthrough HC-LC); aliran
			// itu dipecah menjadi paket ber-prefiks panjang seperti
			// TXT/NULL. Asumsi ini mengikuti framing downstream
			// dnstt; belum terbukti runtime untuk ketiga tipe ini.
			payload, err := DecodePayload(answer)
			if err != nil || len(payload) == 0 {
				continue
			}
			packets = append(packets, splitPackets(payload)...)
		default:
			payload, err := DecodePayload(answer)
			if err != nil {
				continue
			}
			packets = append(packets, splitPackets(payload)...)
		}
	}
	return packets, nil
}

// CompactRecord adalah satu record ringkas untuk upload kecil.
type CompactRecord struct {
	Type uint16
	Data []byte
}

// Capacity menghitung kapasitas transport (byte) record ringkas ini dari
// kapasitas nama (nilai setelah langkah *63/64): 0xFF0A (compact NULL)
// memakai faktor 3/8 dan dibatasi maks 223; 0xFF12 (compact FT) sejajar
// 48 (faktor 5/8); kode lain memakai faktor 5/8 biasa.
func (r CompactRecord) Capacity(nameCapacity int) int {
	return CompactCapacity(r.Type, nameCapacity)
}

// CompactCapacity menerapkan faktor kapasitas varian compact-upload pada
// kapasitas nama (SLOWDNS-DEEP-DIVE.md section 2.5): 0xFF0A (compact
// NULL) memakai faktor 3/8 dan dibatasi maks 223; 0xFF12 (compact FT)
// sejajar 48 (faktor 5/8). Kode lain memakai faktor 5/8 biasa.
func CompactCapacity(code uint16, capacity int) int {
	if code == PayloadCodeCompactNULL {
		c := capacity * 3 / 8
		if c > 223 {
			c = 223
		}
		return c
	}
	return capacity * 5 / 8
}

// EncodeCompactUpload mengodekan satu muatan sebagai upload ringkas:
// base64 URL-safe tanpa padding atas (prefiks panjang 2 byte big-endian
// + data). Dipakai jalur compact (compactQuery) bila UsesCompactUpload
// mengizinkan QTYPE-nya. Alfabet base64 di sini adalah interpretasi
// Wanz - yang terbukti dari bedah hanya "base64" (SLOWDNS-DEEP-DIVE.md
// section 9.2); varian alfabet/pembingkaian pastinya belum terbukti dan
// butuh runtime test. Muatan di atas 65535 byte dipotong (prefiks 2 byte
// tidak muat lebih dari itu).
func EncodeCompactUpload(p []byte) []byte {
	if len(p) > 0xffff {
		p = p[:0xffff]
	}
	framed := make([]byte, 2+len(p))
	binary.BigEndian.PutUint16(framed, uint16(len(p)))
	copy(framed[2:], p)
	out := make([]byte, base64.RawURLEncoding.EncodedLen(len(framed)))
	base64.RawURLEncoding.Encode(out, framed)
	return out
}

// UsesCompactUpload melaporkan apakah satu QTYPE/kode boleh memakai upload
// ringkas (jalur compact base64): TXT, NULL, FT, LC, TU (0xFF00), dan
// varian compact 0xFF0A/0xFF12. RX/VX (SVCB/HTTPS) dan BX memakai jalur
// standar base32, bukan compact (SLOWDNS-DEEP-DIVE.md section 1.3/2.1).
func UsesCompactUpload(qtype uint16) bool {
	switch qtype {
	case RRTypeTXT, RRTypeNULL, RRTypeDNSKEY, RRTypeLC,
		PayloadCodeTU, PayloadCodeCompactNULL, PayloadCodeCompactFT:
		return true
	}
	return false
}

// ResponseCapacity memperkirakan kapasitas muatan respons untuk satu batas
// EDNS dan satu QTYPE. Nilai 0 berarti default 1232 (default server ePro);
// hasil sudah dipotong perkiraan overhead header/record DNS.
func ResponseCapacity(ednsLimit int, qtype uint16) int {
	if ednsLimit <= 0 {
		ednsLimit = 1232
	}
	if ednsLimit < 512 {
		ednsLimit = 512
	}
	// SVCB/HTTPS: min(x-0x2f, 65527) (SLOWDNS-DEEP-DIVE.md section 1.3).
	if qtype == RRTypeSVCB || qtype == RRTypeHTTPS {
		capacity := ednsLimit - 0x2f
		if capacity > 65527 {
			capacity = 65527
		}
		if capacity < 0 {
			capacity = 0
		}
		return capacity
	}
	if ednsLimit > 4096 {
		ednsLimit = 4096
	}
	overhead := 48
	if qtype == RRTypeTXT {
		overhead = 64 // framing character-string TXT
	}
	capacity := ednsLimit - overhead
	if capacity < 0 {
		capacity = 0
	}
	return capacity
}

// NameWireSize mengembalikan panjang wire sebuah nama: tiap label
// menyumbang len(label)+1 byte, ditambah 1 byte terminator root.
func NameWireSize(name Name) int {
	n := 1
	for _, label := range name {
		n += len(label) + 1
	}
	return n
}
