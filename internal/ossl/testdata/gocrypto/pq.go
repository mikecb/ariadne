//go:build go1.24

package main

import (
	"crypto/mlkem"
	"fmt"
)

func postQuantum() {
	for i := 0; i < n; i++ {
		dk := must(mlkem.GenerateKey768())
		_, ct := dk.EncapsulationKey().Encapsulate()
		must(dk.Decapsulate(ct))
		dk2 := must(mlkem.GenerateKey1024())
		_, ct = dk2.EncapsulationKey().Encapsulate()
		must(dk2.Decapsulate(ct))
	}
	fmt.Println("mlkem")
}
