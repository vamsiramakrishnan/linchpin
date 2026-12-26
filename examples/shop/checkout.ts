import { quote as price } from '@demo/pricing'

export function total(unitCents: number): number {
  return price(unitCents, 2) + price(250, 1)
}
