// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package magicsock

import (
	"math/rand/v2"
	"net/netip"
	"reflect"
	"testing"

	"tailscale.com/net/packet"
	"tailscale.com/types/key"
)

func Test_peerMap_oneRelayEpAddrPerNK(t *testing.T) {
	pm := newPeerMap()
	nk := key.NewNode().Public()
	ep := &endpoint{
		nodeID:    1,
		publicKey: nk,
		c:         &Conn{logf: func(msg string, args ...any) {}},
	}
	ep.updateDiscoKey(key.NewDisco().Public())
	pm.upsertEndpoint(ep, key.DiscoPublic{}, false)
	vni := packet.VirtualNetworkID{}
	vni.Set(1)
	relayEpAddrA := epAddr{ap: netip.MustParseAddrPort("127.0.0.1:1"), vni: vni}
	relayEpAddrB := epAddr{ap: netip.MustParseAddrPort("127.0.0.1:2"), vni: vni}
	pm.setNodeKeyForEpAddr(relayEpAddrA, nk)
	pm.setNodeKeyForEpAddr(relayEpAddrB, nk)
	if len(pm.byEpAddr) != 1 {
		t.Fatalf("expected 1 epAddr in byEpAddr, got: %d", len(pm.byEpAddr))
	}
	got := pm.relayEpAddrByNodeKey[nk]
	if got != relayEpAddrB {
		t.Fatalf("expected relay epAddr %v, got: %v", relayEpAddrB, got)
	}
}

func Test_peerMap_nodesOfDisco_upsertCleansOldKey(t *testing.T) {
	pm := newPeerMap()
	nk := key.NewNode().Public()
	discoK1 := key.NewDisco().Public()
	discoK2 := key.NewDisco().Public()

	conn := newTestConn(t)
	ep := &endpoint{
		nodeID:    1,
		publicKey: nk,
		c:         conn,
	}
	ep.updateDiscoKey(discoK1)
	pm.upsertEndpoint(ep, key.DiscoPublic{}, false) // insert with K1

	if !pm.knownPeerDiscoKey(discoK1) {
		t.Fatal("expected K1 to be known after initial upsert")
	}

	// Rotate disco
	ep.updateDiscoKey(discoK2)
	pm.upsertEndpoint(ep, discoK1, false)

	if pm.knownPeerDiscoKey(discoK1) {
		t.Error("old disco key K1 is still known after rotation")
	}
	if old, ok := pm.nodesOfDisco[discoK1]; ok {
		t.Errorf("old disco key K1 should be absent from nodesOfDisco, but entry %v remains", old)
	}
	if !pm.knownPeerDiscoKey(discoK2) {
		t.Error("new disco key K2 should be known after rotation")
	}
}

func Test_peerMap_nodesOfDisco_deleteCleansKey(t *testing.T) {
	pm := newPeerMap()
	nk := key.NewNode().Public()
	dk := key.NewDisco().Public()

	conn := newTestConn(t)
	ep := &endpoint{
		nodeID:        1,
		publicKey:     nk,
		c:             conn,
		endpointState: map[netip.AddrPort]*endpointState{},
	}
	ep.updateDiscoKey(dk)
	pm.upsertEndpoint(ep, key.DiscoPublic{}, false)

	if !pm.knownPeerDiscoKey(dk) {
		t.Fatal("expected disco key to be known after upsert")
	}

	pm.deleteEndpoint(ep)

	if pm.knownPeerDiscoKey(dk) {
		t.Error("disco key is still known after deletion")
	}
	if s, ok := pm.nodesOfDisco[dk]; ok {
		t.Errorf("nodesOfDisco for deleted key: found %v, want absent", s)
	}
}

func Test_peerMap_nodesOfDisco_sharedDiscoKey(t *testing.T) {
	pm := newPeerMap()
	nk1 := key.NewNode().Public()
	nk2 := key.NewNode().Public()
	dk := key.NewDisco().Public()

	conn := newTestConn(t)

	ep1 := &endpoint{
		nodeID:        1,
		publicKey:     nk1,
		c:             conn,
		endpointState: map[netip.AddrPort]*endpointState{},
	}
	ep1.updateDiscoKey(dk)
	pm.upsertEndpoint(ep1, key.DiscoPublic{}, false)

	ep2 := &endpoint{
		nodeID:        2,
		publicKey:     nk2,
		c:             conn,
		endpointState: map[netip.AddrPort]*endpointState{},
	}
	ep2.updateDiscoKey(dk)
	pm.upsertEndpoint(ep2, key.DiscoPublic{}, false)
	if pm.nodesOfDisco[dk].many == nil {
		t.Fatal("shared key did not promote to a set")
	}

	pm.deleteEndpoint(ep1)
	if remaining := pm.nodesOfDisco[dk]; remaining.many != nil || !remaining.contains(nk2) || remaining.len() != 1 {
		t.Fatal("removing shared owner did not preserve compact remaining owner")
	}

	if !pm.knownPeerDiscoKey(dk) {
		t.Error("shared disco key should still be known after one of two peers is removed")
	}

	pm.deleteEndpoint(ep2)

	if pm.knownPeerDiscoKey(dk) {
		t.Error("disco key should be unknown after both peers removed")
	}
}

func TestPeerMapNodesOfDiscoMultipleKeySourcesDeleteEndpoint(t *testing.T) {
	pm := newPeerMap()
	nk := key.NewNode().Public()
	dk1 := key.NewDisco().Public()
	dk2 := key.NewDisco().Public()

	conn := newTestConn(t)

	ep := &endpoint{
		nodeID:        1,
		publicKey:     nk,
		c:             conn,
		endpointState: map[netip.AddrPort]*endpointState{},
	}
	ep.updateDiscoKey(dk1)
	pm.upsertEndpoint(ep, key.DiscoPublic{}, false)
	ep.updateTSMPDiscoKey(dk2)
	pm.upsertEndpoint(ep, key.DiscoPublic{}, true)

	if !pm.knownPeerDiscoKey(dk1) {
		t.Error("disco key 1 should be known")
	}
	if !pm.knownPeerDiscoKey(dk2) {
		t.Error("disco key 2 should be known")
	}

	// Delete endpoint, nothing should be known.
	pm.deleteEndpoint(ep)
	for d, s := range pm.nodesOfDisco {
		for n := range s.all {
			if n == nk {
				t.Errorf("node should be unknown, found nk: %v, under dk: %v", n, d)
			}
		}
	}
}

func TestPeerMapNodesOfDiscoMultipleKeySourcesUpsertEndpoint(t *testing.T) {
	pm := newPeerMap()
	nk := key.NewNode().Public()
	dk1 := key.NewDisco().Public()
	dk2 := key.NewDisco().Public()

	conn := newTestConn(t)

	ep := &endpoint{
		nodeID:        1,
		publicKey:     nk,
		c:             conn,
		endpointState: map[netip.AddrPort]*endpointState{},
	}
	ep.updateDiscoKey(dk1)
	pm.upsertEndpoint(ep, key.DiscoPublic{}, false)
	ep.updateTSMPDiscoKey(dk2)
	pm.upsertEndpoint(ep, key.DiscoPublic{}, true)

	if !pm.knownPeerDiscoKey(dk1) {
		t.Error("disco key 1 should be known")
	}
	if !pm.knownPeerDiscoKey(dk2) {
		t.Error("disco key 2 should be known")
	}

	// Delete control learned key, tsmp key should still be known.
	ep.updateDiscoKey(key.DiscoPublic{})
	pm.upsertEndpoint(ep, dk1, false)
	if !pm.knownPeerDiscoKey(dk2) {
		t.Error("disco key 2 should be known")
	}

	// Delete TSMP learned key, nothing should be known.
	ep.updateTSMPDiscoKey(key.DiscoPublic{})
	pm.upsertEndpoint(ep, dk2, true)
	for d, s := range pm.nodesOfDisco {
		for n := range s.all {
			if n == nk {
				t.Errorf("node should be unknown, found nk: %v, under dk: %v", n, d)
			}
		}
	}
}

func TestDiscoNodesAgainstSet(t *testing.T) {
	keys := []key.NodePublic{{}, key.NewNode().Public(), key.NewNode().Public(), key.NewNode().Public()}
	var compact discoNodes
	ref := make(map[key.NodePublic]struct{})
	check := func() {
		t.Helper()
		got := make(map[key.NodePublic]struct{})
		for k := range compact.all {
			got[k] = struct{}{}
		}
		if !reflect.DeepEqual(got, ref) || compact.len() != len(ref) {
			t.Fatal("compact set differs from reference")
		}
		if (compact.many != nil) != (len(ref) > 1) {
			t.Fatal("incorrect shared storage state")
		}
		for _, k := range keys {
			_, present := ref[k]
			if compact.contains(k) != present {
				t.Fatal("incorrect membership")
			}
		}
		visits := 0
		for range compact.all {
			visits++
			break
		}
		wantVisits := 0
		if len(ref) != 0 {
			wantVisits = 1
		}
		if visits != wantVisits {
			t.Fatal("iterator failed to stop")
		}
	}
	add := func(k key.NodePublic) { compact.add(k); ref[k] = struct{}{}; check() }
	remove := func(k key.NodePublic) { compact.remove(k); delete(ref, k); check() }
	check()
	for range 3 {
		add(keys[0])
		add(keys[0])
		remove(keys[3])
		add(keys[1])
		add(keys[2])
		remove(keys[1])
		remove(keys[0])
		remove(keys[2])
		remove(keys[2])
	}
	rng := rand.New(rand.NewPCG(1, 2))
	for range 1000 {
		k := keys[rng.IntN(len(keys))]
		if rng.IntN(2) == 0 {
			add(k)
		} else {
			remove(k)
		}
	}
}
