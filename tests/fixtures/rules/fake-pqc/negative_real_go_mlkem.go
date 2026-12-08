package pqseal

import "crypto/mlkem"

func NewKey() (*mlkem.DecapsulationKey768, error) {
	return mlkem.GenerateKey768()
}
