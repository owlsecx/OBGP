// OBGP — offline BGP route & RPKI analyzer.
//
// Parses BGP table / UPDATE dumps you provide and flags routing-security
// problems: bogon prefixes, MOAS (multiple-origin AS) conflicts, RPKI/ROA
// validation, suspicious AS-path patterns and communities, with a hijack
// likelihood score. Offline and read-only — it makes no network or BGP calls.
//
// Author  : khaled.s.haddad
// Website : owlsec.org
// License : GPL-3.0
// Go      : 1.21+ (standard library only)
package main
