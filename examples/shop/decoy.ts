// quote() from @demo/pricing is not the quote() used by this file.
export function quote(text: string): string {
  return '“' + text + '”'
}

export const example = quote('pricing.quote(100, 1)')
