// SPDX-License-Identifier: AGPL-3.0-or-later

package config

import "net/netip"

func mustAddress(text string) netip.Addr { return netip.MustParseAddr(text) }
