/** All amounts are integer cents. */
export function quote(unitCents: number, quantity: number): number {
  return quantity <= 0 ? 0 : unitCents * quantity
}

export function currency(): string {
  return 'INR'
}
