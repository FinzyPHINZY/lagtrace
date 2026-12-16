package cli

type outputMode int

const (
	modePlain outputMode = iota
	modeStyled
	modeLive
)

type modeInput struct {
	TTY        bool
	Term       string
	NoColor    bool
	Quiet      bool
	Format     string
	OutputPath string
	Width      int
}

func chooseMode(in modeInput, liveEnabled bool) outputMode {
	if !in.TTY || in.Term == "dumb" || in.Quiet || in.OutputPath != "" {
		return modePlain
	}
	if in.Format != "" && in.Format != "human" {
		return modePlain
	}
	if liveEnabled {
		return modeLive
	}
	return modeStyled
}
