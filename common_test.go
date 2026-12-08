package jwtpqc

import (
	"bytes"
	"crypto/mldsa"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

const ()

var ()

func TestGetSubjectPublicKeyInfoFromPEM(t *testing.T) {
	pubKeyPEMBytes, err := os.ReadFile("example/certs/ml-dsa-44-public.pem")
	require.NoError(t, err)

	r, err := GetSubjectPublicKeyInfoFromPEM(pubKeyPEMBytes)
	require.NoError(t, err)

	require.Equal(t, r.Parameters(), mldsa.MLDSA44())
}

func TestGetSubjectPrivateKeyInfoFromPEM(t *testing.T) {
	prKeyPEMBytes, err := os.ReadFile("example/certs/bare_seed/ml-dsa-44-private.pem")
	require.NoError(t, err)

	r, err := GetPrivateKeyInfoFromPEM(prKeyPEMBytes)
	require.NoError(t, err)

	require.Equal(t, r.PublicKey().Parameters(), mldsa.MLDSA44())
}

func TestGetPEMFromMLDSAPublicKey(t *testing.T) {
	pubKeyPEMBytes, err := os.ReadFile("example/certs/ml-dsa-44-public.pem")
	require.NoError(t, err)

	r, err := GetSubjectPublicKeyInfoFromPEM(pubKeyPEMBytes)
	require.NoError(t, err)

	s, err := GetPEMFromMLDSAPublicKey(r)
	require.NoError(t, err)

	require.True(t, bytes.Equal(pubKeyPEMBytes, bytes.TrimRight(s, "\r\n")))
}

func TestGetPEMFromMLDSAPrivateKey(t *testing.T) {
	prKeyPEMBytes, err := os.ReadFile("example/certs/bare_seed/ml-dsa-44-private.pem")
	require.NoError(t, err)

	r, err := GetPrivateKeyInfoFromPEM(prKeyPEMBytes)
	require.NoError(t, err)

	s, err := GetPEMFromMLDSAPrivateKey(r)
	require.NoError(t, err)

	require.True(t, bytes.Equal(prKeyPEMBytes, bytes.TrimRight(s, "\r\n")))
}
