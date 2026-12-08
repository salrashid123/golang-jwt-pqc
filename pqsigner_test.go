package jwtpqc

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

const ()

var ()

func TestNewContext(t *testing.T) {
	// TODO: write test cases
	ctx := context.Background()
	_, err := NewSignerContext(ctx, &SignerConfig{})
	require.NoError(t, err)
}
