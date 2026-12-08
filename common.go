package jwtpqc

import (
	"crypto/mldsa"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
)

type JSONWebKeySet struct {
	Keys []JSONWebKey `json:"keys"`
}

// https://github.com/go-jose/go-jose/blob/main/jwk.go#L42C1-L68C2
type JSONWebKey struct {
	Use string `json:"use,omitempty"`
	Kty string `json:"kty,omitempty"`
	Kid string `json:"kid,omitempty"`
	Alg string `json:"alg,omitempty"`
	Pub []byte `json:"pub,omitempty"`
}

//	PrivateKeyInfo ::= SEQUENCE {
//	  version                   Version,
//	  privateKeyAlgorithm       PrivateKeyAlgorithmIdentifier,
//	  privateKey                PrivateKey,
//	  attributes           [0]  IMPLICIT Attributes OPTIONAL }
//
// Version ::= INTEGER
// PrivateKeyAlgorithmIdentifier ::= AlgorithmIdentifier
// PrivateKey ::= OCTET STRING
// Attributes ::= SET OF Attribute
type PrivateKeyInfo struct {
	Version             int
	PrivateKeyAlgorithm pkix.AlgorithmIdentifier
	PrivateKey          []byte      `asn1:""`                            // The actual key data, an OCTET STRING
	Attributes          []Attribute `asn1:"optional,tag:0,implicit,set"` // Optional attributes
}

//	Attribute ::= SEQUENCE {
//	  attrType OBJECT IDENTIFIER,
//	  attrValues SET OF AttributeValue }
//
// AttributeValue ::= ANY
type Attribute struct {
	Type asn1.ObjectIdentifier
	// This should be a SET OF ANY, but Go's asn1 parser can't handle slices of
	// RawValues. Use value() to get an AnySet of the value.
	RawValue []asn1.RawValue `asn1:"set"`
}

//	SubjectPublicKeyInfo  ::=  SEQUENCE  {
//	     algorithm            AlgorithmIdentifier,
//	     subjectPublicKey     BIT STRING  }
type SubjectPublicKeyInfo struct {
	Algorithm pkix.AlgorithmIdentifier
	PublicKey asn1.BitString
}

var (
	OidMLDSA44 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17}
	OidMLDSA65 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}
	OidMLDSA87 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 19}
)

func GetPEMFromMLDSAPrivateKey(pr *mldsa.PrivateKey) ([]byte, error) {
	params := pr.PublicKey().Parameters()
	var keyOID asn1.ObjectIdentifier
	if params == mldsa.MLDSA44() {
		keyOID = OidMLDSA44
	} else if params == mldsa.MLDSA65() {
		keyOID = OidMLDSA65
	} else if params == mldsa.MLDSA87() {
		keyOID = OidMLDSA87
	} else {
		return nil, fmt.Errorf("unsupported algorithm %s\n", params.String())
	}
	p := PrivateKeyInfo{
		Version: 0,
		PrivateKeyAlgorithm: pkix.AlgorithmIdentifier{
			Algorithm: keyOID,
		},
		PrivateKey: pr.Bytes(),
	}

	derBytes, err := asn1.Marshal(p)
	if err != nil {
		return nil, fmt.Errorf("Error marshalling ans1 PrivateKey %v\n", err)
	}

	block := &pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: derBytes,
	}
	pemBytes := pem.EncodeToMemory(block)
	if pemBytes == nil {
		return nil, fmt.Errorf("failed to encode PEM block")
	}
	return pemBytes, nil
}

func GetPEMFromMLDSAPublicKey(pu *mldsa.PublicKey) ([]byte, error) {
	params := pu.Parameters()
	var keyOID asn1.ObjectIdentifier
	if params == mldsa.MLDSA44() {
		keyOID = OidMLDSA44
	} else if params == mldsa.MLDSA65() {
		keyOID = OidMLDSA65
	} else if params == mldsa.MLDSA87() {
		keyOID = OidMLDSA87
	} else {
		return nil, fmt.Errorf("unsupported algorithm %s\n", params.String())
	}
	p := SubjectPublicKeyInfo{
		Algorithm: pkix.AlgorithmIdentifier{
			Algorithm: keyOID,
		},
		PublicKey: asn1.BitString{
			Bytes: pu.Bytes(),
		},
	}

	derBytes, err := asn1.Marshal(p)
	if err != nil {
		return nil, fmt.Errorf("Error marshalling ans1 PublicKey %v\n", err)
	}

	block := &pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: derBytes,
	}
	pemBytes := pem.EncodeToMemory(block)
	if pemBytes == nil {
		return nil, fmt.Errorf("failed to encode PEM block")
	}
	return pemBytes, nil
}

func GetSubjectPublicKeyInfoFromPEM(in []byte) (*mldsa.PublicKey, error) {

	pubPEMblock, rest := pem.Decode(in)
	if len(rest) != 0 {
		return &mldsa.PublicKey{}, fmt.Errorf("trailing data found during pemDecode")
	}

	var si SubjectPublicKeyInfo

	_, err := asn1.Unmarshal(pubPEMblock.Bytes, &si)
	if err != nil {
		return &mldsa.PublicKey{}, fmt.Errorf("Error unmarshalling pem key %v", err)
	}
	var params mldsa.Parameters
	if si.Algorithm.Algorithm.Equal(OidMLDSA44) {
		params = mldsa.MLDSA44()
	} else if si.Algorithm.Algorithm.Equal(OidMLDSA65) {
		params = mldsa.MLDSA65()
	} else if si.Algorithm.Algorithm.Equal(OidMLDSA87) {
		params = mldsa.MLDSA87()
	} else {
		return &mldsa.PublicKey{}, fmt.Errorf("unsupported algorithm %s\n", si.Algorithm.Algorithm)
	}
	s, err := mldsa.NewPublicKey(params, si.PublicKey.Bytes)
	if err != nil {
		return &mldsa.PublicKey{}, fmt.Errorf("Error recreating public key %v", err)
	}
	return s, nil

}

func GetPrivateKeyInfoFromPEM(in []byte) (*mldsa.PrivateKey, error) {

	pubPEMblock, rest := pem.Decode(in)
	if len(rest) != 0 {
		return &mldsa.PrivateKey{}, fmt.Errorf("trailing data found during pemDecode")
	}

	var si PrivateKeyInfo

	_, err := asn1.Unmarshal(pubPEMblock.Bytes, &si)
	if err != nil {
		return &mldsa.PrivateKey{}, fmt.Errorf("Error unmarshalling pem key %v", err)
	}

	var params mldsa.Parameters

	if si.PrivateKeyAlgorithm.Algorithm.Equal(OidMLDSA44) {
		params = mldsa.MLDSA44()
	} else if si.PrivateKeyAlgorithm.Algorithm.Equal(OidMLDSA65) {
		params = mldsa.MLDSA65()
	} else if si.PrivateKeyAlgorithm.Algorithm.Equal(OidMLDSA87) {
		params = mldsa.MLDSA87()
	} else {
		return &mldsa.PrivateKey{}, fmt.Errorf("unsupported algorithm %s\n", si.PrivateKeyAlgorithm.Algorithm)
	}
	s, err := mldsa.NewPrivateKey(params, si.PrivateKey)
	if err != nil {
		return &mldsa.PrivateKey{}, fmt.Errorf("Error recreating private key %v", err)
	}
	return s, nil

}
