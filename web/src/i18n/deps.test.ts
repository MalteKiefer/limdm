import { expect, it } from 'vitest'
import { catalogsOf } from './catalog'

// The inbox request detail (deep link from the bell) shows the Flathub
// badges of the config area (config.meta*).
it.each(['inbox', 'home'] as const)('loads the config catalog with %s', (id) => {
  expect(catalogsOf(id)).toContain('config')
})
