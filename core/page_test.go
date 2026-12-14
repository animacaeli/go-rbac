package core

import (
	"math"
	"testing"

	"github.com/animacaeli/go-rbac/internal/repository"
	"github.com/stretchr/testify/require"
)

func TestPageBounds(t *testing.T) {
	// Arrange
	for _, p := range []PageRequest{{Limit: -1}, {Limit: 1001}, {Offset: -1}, {Offset: math.MaxInt}} {
		// Act
		_, err := readPage(p, func(repository.Window) ([]string, error) { t.Fatal("invalid window reached database"); return nil, nil })
		// Assert
		require.ErrorIs(t, err, ErrInvalidPage)
	}
}
