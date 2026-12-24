// SPDX-License-Identifier: AGPL-3.0-or-later

package config

import "net/netip"

func mustAddr(s string) netip.Addr { return netip.MustParseAddr(s) }
