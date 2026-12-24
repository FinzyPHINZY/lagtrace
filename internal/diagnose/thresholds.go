package diagnose

import "time"

const (
	TTFBDominantShare     = 0.50
	SetupDominantShare    = 0.50
	BodyDominantShare     = 0.50
	RedirectOverheadShare = 0.25
	WarmPersistTolerance  = 0.20
	TLSvsRTTFactor        = 4
)

const (
	TTFBDominantMin  = 200 * time.Millisecond
	SetupDominantMin = 200 * time.Millisecond
	DNSSlow          = 200 * time.Millisecond
	TLSSlowMin       = 100 * time.Millisecond
)

const (
	CertExpiringWarnDays  = 14
	CertExpiringErrorDays = 3
)

const (
	CompareMinDelta = 20 * time.Millisecond
	CompareMinRatio = 1.5
)
