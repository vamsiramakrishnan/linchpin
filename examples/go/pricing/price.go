package pricing

func Quote(unitCents, quantity int) int {
	return unitCents * quantity
}
