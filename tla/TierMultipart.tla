----------------------------- MODULE TierMultipart -----------------------------
(*
 * Formal TLA+ specification of s3proxy hot/cold tiering & multipart lifecycle.
 *
 * Invariants verified:
 *  - SingleTierTruth: a committed object exists in hot, cold, or both (during migration), never lost
 *  - NoOrphanPartsAfterFinalize: once a multipart upload is completed or aborted, parts are empty
 *)
EXTENDS Naturals

CONSTANTS MaxParts

VARIABLES uploadState, uploadedParts, objectTier

vars == <<uploadState, uploadedParts, objectTier>>

Init ==
  /\ uploadState = "idle"
  /\ uploadedParts = {}
  /\ objectTier = "none"

InitiateMultipart ==
  /\ uploadState = "idle"
  /\ uploadState' = "open"
  /\ UNCHANGED <<uploadedParts, objectTier>>

UploadPart(p) ==
  /\ uploadState = "open"
  /\ p \in 1..MaxParts
  /\ uploadedParts' = uploadedParts \cup {p}
  /\ UNCHANGED <<uploadState, objectTier>>

CompleteMultipart ==
  /\ uploadState = "open"
  /\ uploadedParts /= {}
  /\ uploadState' = "completed"
  /\ uploadedParts' = {}
  /\ objectTier' = "hot"

AbortMultipart ==
  /\ uploadState = "open"
  /\ uploadState' = "aborted"
  /\ uploadedParts' = {}
  /\ UNCHANGED objectTier

DemoteToCold ==
  /\ objectTier = "hot"
  /\ objectTier' = "cold"
  /\ UNCHANGED <<uploadState, uploadedParts>>

PromoteToHot ==
  /\ objectTier = "cold"
  /\ objectTier' = "hot"
  /\ UNCHANGED <<uploadState, uploadedParts>>

Next ==
  \/ InitiateMultipart
  \/ \E p \in 1..MaxParts : UploadPart(p)
  \/ CompleteMultipart
  \/ AbortMultipart
  \/ DemoteToCold
  \/ PromoteToHot

SingleTierTruth ==
  (uploadState = "completed") => (objectTier \in {"hot", "cold"})

NoOrphanPartsAfterFinalize ==
  (uploadState \in {"completed", "aborted"}) => (uploadedParts = {})

Spec == Init /\ [][Next]_vars
=============================================================================
