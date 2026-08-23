package store

import "strings"

// Staging-namespace conventions shared by the pool sweeps (local and
// s3store backends both implement RemoveStaleTemps and must agree on what
// "staging" looks like — a mismatch means one backend leaks leftovers the
// other would reclaim).
//
// TmpPrefix names the staging namespace the tier layer streams writes into
// ("tmp/<hex>", see tier.newTmpKey): bytes go to "tmp/<nonce>" (nonce = 32
// hex chars), and are then either renamed out to the content id (new
// content) or deleted (dedup hit / bad digest). A crash or failed delete
// between those steps leaves the key behind, with no index row pointing at
// it — the sweeps reclaim it by age.
//
// NOTE: this makes the bucket name "tmp" effectively RESERVED on every
// pool — a real user bucket "tmp" whose object happens to be named like
// staging (see IsTierTmpName) can be swept by age. The tier convention
// chooses this tradeoff; documented in README "已知限制".
const TmpPrefix = "tmp/"

// TmpSuffix and MetaSuffix are the LOCAL pool's write-staging suffixes
// ("<key>.tmp" while streaming, "<key>.meta.json" sidecar). They are part
// of the shared shape gate only so one predicate serves both backends
// (S3 pools never create them, but stripping them is harmless there).
const (
	TmpSuffix  = ".tmp"
	MetaSuffix = ".meta.json"
)

// IsTierTmpName reports whether a name below TmpPrefix has the staging
// shape: the in-flight write nonce (32 hex chars) or the sha256 content id
// (64 hex chars), optionally with the .tmp / .meta.json staging suffixes.
// The sweep must only ever delete these shapes under "tmp/": a user bucket
// literally named "tmp" is legal (the tier reserves the name by
// convention), and its real objects must never be swept by age.
//
// The local pool additionally applies this predicate to root-level
// "<64hex>.tmp" promote leftovers (see local.RemoveStaleTemps); the suffix
// requirement there keeps a finalized "<id>" — a live resource — safe.
//
// Discovery background: 2026-08 review — the first sweep matched only the
// ".tmp" suffix, missing finalized "tmp/<hex>" leftovers entirely; the
// first fix accepted only 64-hex names, but the tier's staging nonce is 32
// hex chars, so the real leftover shape still survived. The predicate was
// then shared with the s3store sweep, which had no cleanup at all.
func IsTierTmpName(name string) bool {
	name = strings.TrimSuffix(name, TmpSuffix)
	name = strings.TrimSuffix(name, MetaSuffix)
	if len(name) != 32 && len(name) != 64 {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}
