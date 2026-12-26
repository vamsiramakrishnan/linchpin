package shop

import tariffs "example.org/pricing"

func Total(unitCents int) int {
	return tariffs.Quote(unitCents, 2) + tariffs.Quote(250, 1)
}
