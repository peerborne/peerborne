import { describe, expect, it } from '@jest/globals'
import { RefillingBucket } from './refilling-bucket.js'

describe('RefillingBucket', () => {
  it('starts full, refills linearly up to capacity, and ignores backward clocks', () => {
    const bucket = new RefillingBucket(100, 0.5, 1_000)
    expect(bucket.available(1_000)).toBe(100)
    expect(bucket.spend(60, 1_000)).toBe(true)
    expect(bucket.available(1_000)).toBe(40)
    expect(bucket.available(900)).toBe(40)
    expect(bucket.available(1_050)).toBe(65)
    expect(bucket.available(2_000)).toBe(100)
  })

  it('tracks overdrafts and computes exact wait time until target balance', () => {
    const bucket = new RefillingBucket(50, 2, 0)
    expect(bucket.spend(70, 0)).toBe(false)
    expect(bucket.available(0)).toBe(-20)
    expect(bucket.msUntil(0, 0)).toBe(10)
    expect(bucket.msUntil(0, 10)).toBe(0)
    expect(bucket.msUntil(30, 10)).toBe(15)
  })
})
