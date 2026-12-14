// Package clean is the fixture of ctcheck that has no finding.
package clean

// Select returns a when pick is all ones and b when it is zero.
//
//faest:ct
func Select(pick, a, b uint64) uint64 { return b ^ pick&(a^b) }

// Fold xors the first count words of a table with a constant bound.
//
//faest:ct
func Fold(table *[8]uint64) uint64 {
	var res uint64

	for i := range len(table) {
		res ^= table[i]
	}

	return res
}
