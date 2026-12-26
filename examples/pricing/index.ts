/** All amounts are integer cents. */
export function quote(unitCents: number, quantity: number): number {
  return unitCents * quantity
}

export function currency(): string {
  return 'INR'
}
