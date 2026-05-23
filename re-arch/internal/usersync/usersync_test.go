package usersync

import "testing"

func TestChunk(t *testing.T) {
	got := chunk([]string{"a", "b", "c", "d", "e"}, 2)
	if len(got) != 3 {
		t.Fatalf("want 3 chunks, got %d", len(got))
	}
	if len(got[0]) != 2 || len(got[2]) != 1 {
		t.Errorf("unexpected chunk sizes: %v", got)
	}

	if chunk(nil, 2) != nil {
		t.Error("nil input should yield nil")
	}

	// size <= 0 falls back to a default and yields a single chunk for small input.
	if c := chunk([]string{"x", "y"}, 0); len(c) != 1 {
		t.Errorf("want 1 chunk for default size, got %d", len(c))
	}
}
