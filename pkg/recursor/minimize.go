package recursor

import "github.com/miekg/dns"

func (r *Resolver) cachedIntermediate(zone, name string) bool {
	res := r.fromCache(name, dns.TypeA, false)
	if res == nil {
		return false
	}
	var sec secStatus
	if n := res.neg; n != nil {
		if n.zone != zone || n.rcode != dns.RcodeSuccess || n.soa == nil || n.soa.name != zone || n.scope != 0 {
			return false
		}
		sec, _ = n.status()
	} else {
		s := res.sets[0]
		if s.zone != zone || s.rtype != dns.TypeA || s.scope != 0 {
			return false
		}
		sec, _ = s.status()
	}
	return sec == secSecure || sec == secInsecure || !r.dnssecEnabled() && sec == secUnchecked
}

func (r *Resolver) rememberIntermediate(st *reqState, sr *serverResponse, zone, name string) {
	if st.depth > 0 || st.noWait || len(st.intermediate) >= maxMinimizeSteps || !sr.msg.Authoritative || sr.msg.Rcode != dns.RcodeSuccess || !st.validate && r.dnssecEnabled() {
		return
	}
	if sr.kind == kindAnswer {
		sets := r.answerSets(sr, zone, name, dns.TypeA)
		if len(sets) == 1 && sets[0].rtype == dns.TypeA && r.now().Before(sets[0].expire) {
			st.intermediate = append(st.intermediate, lookupResult{sets: sets})
		}
		return
	}
	n := r.negativeAnswer(sr, zone, name, dns.TypeA)
	if n.soa != nil && n.soa.name == zone && r.now().Before(n.expire) {
		st.intermediate = append(st.intermediate, lookupResult{neg: n})
	}
}

func (r *Resolver) storeIntermediates(st *reqState) {
	for _, res := range st.intermediate {
		var name, zone, signer string
		if n := res.neg; n != nil {
			name, zone, signer = n.name, n.zone, negSigner(n)
		} else {
			s := res.sets[0]
			name, zone, signer = s.name, s.zone, signerOf(s.sigs)
		}
		if st.validate {
			z := r.cache.getKeys(zone)
			if z == nil || z.zone != zone {
				continue
			}
			sec := z.status
			if sec == secSecure {
				if signer != zone {
					continue
				}
				if res.neg != nil {
					sec, _, _ = r.verifyNegative(st, res.neg, z)
				} else {
					sec, _, _ = r.verifySet(st, res.sets[0], z)
				}
			}
			if sec != secSecure && sec != secInsecure {
				continue
			}
			if res.neg != nil {
				res.neg.setStatus(sec, 0)
			} else {
				res.sets[0].setStatus(sec, 0)
			}
		}
		r.insertIntermediate(name, &res)
	}
}

func (r *Resolver) insertIntermediate(name string, res *lookupResult) {
	mu := r.cache.lockName(name)
	defer mu.Unlock()
	if r.fromCache(name, dns.TypeA, false) != nil {
		return
	}
	if n := res.neg; n != nil {
		if n.scope == 0 && r.now().Before(n.expire) {
			r.cache.putNeg(n)
		}
	} else if s := res.sets[0]; s.scope == 0 && r.now().Before(s.expire) {
		r.cache.putSet(s)
	}
}
