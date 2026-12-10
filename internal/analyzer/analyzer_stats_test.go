package analyzer

import (
	"bytes"
	"math"
	"math/rand"
	"testing"
)

func TestAnalyzeDistributionCryptoVsStructuredStats(t *testing.T) {
	// 1. Uniform pseudo-random bytes (simulating encrypted payload)
	rng := rand.New(rand.NewSource(42))
	randBuf := make([]byte, 32768)
	for i := range randBuf {
		randBuf[i] = byte(rng.Intn(256))
	}
	repRand := AnalyzeDistribution(randBuf, 256)
	if repRand.OverallEntropy < 7.9 {
		t.Fatalf("expected uniform random entropy >= 7.9, got %.4f", repRand.OverallEntropy)
	}
	if repRand.ChiSquare < 150 || repRand.ChiSquare > 360 {
		t.Fatalf("expected uniform random ChiSquare in [150,360], got %.2f", repRand.ChiSquare)
	}
	if math.Abs(repRand.ArithmeticMean-127.5) > 3.0 {
		t.Fatalf("expected mean near 127.5, got %.2f", repRand.ArithmeticMean)
	}
	if math.Abs(repRand.SerialCorrelation) > 0.05 {
		t.Fatalf("expected serial correlation near 0, got %.4f", repRand.SerialCorrelation)
	}
	if repRand.MonteCarloPi < 2.9 || repRand.MonteCarloPi > 3.4 {
		t.Fatalf("expected Monte Carlo Pi near 3.14159, got %.4f", repRand.MonteCarloPi)
	}

	// Reader version must produce identical statistical results
	repReader := AnalyzeDistributionReader(bytes.NewReader(randBuf), len(randBuf), 256)
	if math.Abs(repReader.ChiSquare-repRand.ChiSquare) > 1e-6 || math.Abs(repReader.SerialCorrelation-repRand.SerialCorrelation) > 1e-6 {
		t.Fatalf("reader stats diverged from slice stats: slice=%+v reader=%+v", repRand, repReader)
	}

	// 2. Repeating structured pattern (high serial correlation & massive ChiSquare)
	pat := bytes.Repeat([]byte("ABCDEFGH"), 1024)
	repPat := AnalyzeDistribution(pat, 256)
	if repPat.ChiSquare < 10000 {
		t.Fatalf("expected repeating pattern ChiSquare > 10000, got %.2f", repPat.ChiSquare)
	}
	if repPat.RandomnessVerdict == repRand.RandomnessVerdict {
		t.Fatalf("expected different verdict for structured vs random payload")
	}
}
