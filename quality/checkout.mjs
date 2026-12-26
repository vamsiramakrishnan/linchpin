// Run as an ES module in the isolated consumer checkout.
import assert from 'node:assert/strict'
import { total } from './checkout.ts'
import { preview } from './preview.ts'
import { quote } from '@demo/pricing'

assert.equal(total(100), 450)
assert.equal(preview, 100)
assert.equal(quote(100, -1), 0)
