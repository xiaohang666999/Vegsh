package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"fmt"
	"math/big"
	"strings"

	"golang.org/x/crypto/blowfish"
)

// Proton SRP (auth version 4) as used by the official clients: little-endian
// integers, bcrypt-then-expandHash password, generator 2. The signed modulus
// body is taken from the PGP clearsigned message the API returns; the
// signature itself is not re-checked here (the modulus still has to be a
// 2048-bit safe-looking prime for proofs to succeed).

var bcryptEncoding = base64.NewEncoding("./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789").WithPadding(base64.NoPadding)

func expandHash(data []byte) []byte {
	part0 := sha512.Sum512(append(data, 0))
	part1 := sha512.Sum512(append(data, 1))
	part2 := sha512.Sum512(append(data, 2))
	part3 := sha512.Sum512(append(data, 3))
	return bytes.Join([][]byte{part0[:], part1[:], part2[:], part3[:]}, nil)
}

func hashPasswordV4(password, salt, modulus []byte) ([]byte, error) {
	encodedSalt := bcryptEncoding.EncodeToString(append(append([]byte{}, salt...), []byte("proton")...))
	crypted, err := bcryptHashY10(password, encodedSalt)
	if err != nil {
		return nil, err
	}
	return expandHash(append(crypted, modulus...)), nil
}

func bcryptHashY10(password []byte, encodedSalt string) ([]byte, error) {
	if len(encodedSalt) < 22 {
		return nil, fmt.Errorf("bcrypt salt too short")
	}
	salt, err := bcryptEncoding.DecodeString(encodedSalt[:22])
	if err != nil {
		return nil, err
	}
	if len(salt) > 16 {
		salt = salt[:16]
	}
	for len(salt) < 16 {
		salt = append(salt, 0)
	}
	hash, err := bcryptCore(password, salt, 10)
	if err != nil {
		return nil, err
	}
	out := []byte("$2y$10$" + encodedSalt[:22] + bcryptEncoding.EncodeToString(hash))
	if len(out) > 60 {
		out = out[:60]
	}
	return out, nil
}

var bcryptMagic = []byte("OrpheanBeholderScryDoubt")

func bcryptCore(password, salt []byte, cost int) ([]byte, error) {
	c, err := blowfish.NewSaltedCipher(password, salt)
	if err != nil {
		return nil, err
	}
	rounds := 1 << cost
	for i := 0; i < rounds; i++ {
		blowfish.ExpandKey(password, c)
		blowfish.ExpandKey(salt, c)
	}
	cipherData := make([]byte, len(bcryptMagic))
	copy(cipherData, bcryptMagic)
	for i := 0; i < 24; i += 8 {
		for j := 0; j < 64; j++ {
			c.Encrypt(cipherData[i:i+8], cipherData[i:i+8])
		}
	}
	return cipherData[:23], nil
}

func extractSignedModulus(signed string) (string, error) {
	const begin = "-----BEGIN PGP SIGNED MESSAGE-----"
	const sig = "-----BEGIN PGP SIGNATURE-----"
	i := strings.Index(signed, begin)
	j := strings.Index(signed, sig)
	if i < 0 || j < 0 || j <= i {
		// Some responses already carry the bare modulus.
		s := strings.TrimSpace(signed)
		if s != "" && !strings.Contains(s, "BEGIN PGP") {
			return s, nil
		}
		return "", fmt.Errorf("proton modulus: not a signed message")
	}
	body := signed[i+len(begin) : j]
	lines := strings.Split(body, "\n")
	var out []string
	blank := false
	for _, ln := range lines {
		ln = strings.TrimRight(ln, "\r")
		if !blank {
			if strings.TrimSpace(ln) == "" {
				blank = true
			}
			continue
		}
		if strings.TrimSpace(ln) == "" {
			continue
		}
		out = append(out, strings.TrimSpace(ln))
	}
	if len(out) == 0 {
		return "", fmt.Errorf("proton modulus: empty body")
	}
	return strings.Join(out, ""), nil
}

func srpToInt(arr []byte) *big.Int {
	reversed := make([]byte, len(arr))
	for i := 0; i < len(arr); i++ {
		reversed[len(arr)-1-i] = arr[i]
	}
	return new(big.Int).SetBytes(reversed)
}

func srpFromInt(bitLength int, num *big.Int) []byte {
	arr := num.Bytes()
	reversed := make([]byte, bitLength/8)
	for i := 0; i < len(arr) && i < len(reversed); i++ {
		reversed[len(arr)-1-i] = arr[i]
	}
	if len(arr) > len(reversed) {
		// Keep the least-significant bytes, matching Proton's fromInt.
		src := arr[len(arr)-len(reversed):]
		for i := 0; i < len(src); i++ {
			reversed[len(src)-1-i] = src[i]
		}
	}
	return reversed
}

type protonSRPAuth struct {
	modulus          []byte
	hashedPassword   []byte
	serverEphemeral  []byte
}

func newProtonVerifier(password []byte, signedModulus string, salt []byte) ([]byte, []byte, error) {
	modStr, err := extractSignedModulus(signedModulus)
	if err != nil {
		return nil, nil, err
	}
	modulus, err := base64.StdEncoding.DecodeString(modStr)
	if err != nil {
		return nil, nil, fmt.Errorf("proton modulus: %w", err)
	}
	hashed, err := hashPasswordV4(password, salt, modulus)
	if err != nil {
		return nil, nil, err
	}
	bitLength := len(modulus) * 8
	v := new(big.Int).Exp(big.NewInt(2), srpToInt(hashed), srpToInt(modulus))
	return modulus, srpFromInt(bitLength, v), nil
}

func newProtonAuth(password []byte, username, b64salt, signedModulus, serverEphemeral string) (*protonSRPAuth, error) {
	modStr, err := extractSignedModulus(signedModulus)
	if err != nil {
		return nil, err
	}
	modulus, err := base64.StdEncoding.DecodeString(modStr)
	if err != nil {
		return nil, fmt.Errorf("proton modulus: %w", err)
	}
	salt, err := base64.StdEncoding.DecodeString(b64salt)
	if err != nil {
		return nil, fmt.Errorf("proton salt: %w", err)
	}
	hashed, err := hashPasswordV4(password, salt, modulus)
	if err != nil {
		return nil, err
	}
	eph, err := base64.StdEncoding.DecodeString(serverEphemeral)
	if err != nil {
		return nil, fmt.Errorf("proton ephemeral: %w", err)
	}
	_ = username
	return &protonSRPAuth{modulus: modulus, hashedPassword: hashed, serverEphemeral: eph}, nil
}

type protonProofs struct {
	ClientEphemeral     []byte
	ClientProof         []byte
	ExpectedServerProof []byte
}

func (a *protonSRPAuth) generateProofs() (*protonProofs, error) {
	bitLength := len(a.modulus) * 8
	N := srpToInt(a.modulus)
	g := big.NewInt(2)
	B := srpToInt(a.serverEphemeral)
	Nm1 := new(big.Int).Sub(N, big.NewInt(1))
	if B.Cmp(big.NewInt(1)) <= 0 || B.Cmp(Nm1) >= 0 {
		return nil, fmt.Errorf("proton srp: server ephemeral out of bounds")
	}
	k := srpToInt(expandHash(append(srpFromInt(bitLength, g), srpFromInt(bitLength, N)...)))
	k.Mod(k, N)

	var aSecret, A *big.Int
	var Abytes []byte
	for {
		var err error
		aSecret, err = rand.Int(rand.Reader, Nm1)
		if err != nil {
			return nil, err
		}
		if aSecret.BitLen() < bitLength*2 {
			continue
		}
		A = new(big.Int).Exp(g, aSecret, N)
		Abytes = srpFromInt(bitLength, A)
		u := srpToInt(expandHash(append(Abytes, a.serverEphemeral...)))
		if u.Sign() != 0 {
			break
		}
	}
	u := srpToInt(expandHash(append(Abytes, a.serverEphemeral...)))
	x := srpToInt(a.hashedPassword)
	// S = (B - k * g^x) ^ (a + u*x) mod N
	gx := new(big.Int).Exp(g, x, N)
	base := new(big.Int).Mul(k, gx)
	base.Mod(base, N)
	base.Sub(B, base)
	base.Mod(base, N)
	exp := new(big.Int).Mul(u, x)
	exp.Add(exp, aSecret)
	exp.Mod(exp, Nm1)
	S := new(big.Int).Exp(base, exp, N)
	Sbytes := srpFromInt(bitLength, S)
	M1 := expandHash(bytes.Join([][]byte{Abytes, a.serverEphemeral, Sbytes}, nil))
	M2 := expandHash(bytes.Join([][]byte{Abytes, M1, Sbytes}, nil))
	return &protonProofs{ClientEphemeral: Abytes, ClientProof: M1, ExpectedServerProof: M2}, nil
}
