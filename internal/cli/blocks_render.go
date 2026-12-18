package cli

// The configuration blocks of a scope, and of one device, as the renderers
// take them (0.2.7): the resolution of internal/policy, once per render for
// a walkthrough and once per device that has blocks of its own for a batch.

import (
	"strings"

	"github.com/rett/tacctl/internal/blocks"
	"github.com/rett/tacctl/internal/devices"
	"github.com/rett/tacctl/internal/policy"
)

// blockOverride is a block text laid in place of the file of one level
// ('block check --against' plans a device with a text that is not yet in
// force): the file in force, and the manifest, are not consulted for that
// level and block.
type blockOverride struct {
	level blocks.Level
	block string
	text  []byte
}

// forLevel is the override's text when it is for this level and block, else
// the text in hand.
func (o *blockOverride) forLevel(l blocks.Level, block string, in []byte) []byte {
	if o == nil || o.block != block || o.level.IsDevice() != l.IsDevice() {
		return in
	}
	if l.IsDevice() && !strings.EqualFold(o.level.Device, l.Device) || !l.IsDevice() && o.level.Scope != l.Scope {
		return in
	}
	return o.text
}

// blockLayer is a policy.BlockLayers as the renderers' word for it.
func blockLayer(l policy.BlockLayers) devices.BlockLayer {
	switch {
	case l.Scope && l.Device:
		return devices.LayerScopeDevice
	case l.Device:
		return devices.LayerDevice
	}
	return devices.LayerScope
}

// blockLayers are the layers each block of a render was made of, by the name
// of the block (a block with no entry has none in force).
type blockLayers map[string]policy.BlockLayers

// resolveBlocks are the blocks a device of scope and vendor is rendered
// with: the blocks of a Junos (snmp, system, policy-options, firewall) or an IOS
// (snmp, system) device, from blocks.KnownBlocksFor; the scope's files and,
// for a device named, its own over them (a layer's file is read when the
// manifest names it). The zero Blocks is none. The layers are by the name of
// the block.
func (inv *invocation) resolveBlocks(vendor, scope, device string, ov *blockOverride) (devices.Blocks, blockLayers, error) {
	layers := blockLayers{}
	store, cfg := inv.deviceBlockStore(), inv.app.Conf()
	text := func(l blocks.Level, block string) ([]byte, error) {
		if ov != nil && ov.block == block && ov.forLevel(l, block, nil) != nil {
			return ov.text, nil
		}
		return policy.LayerTextFor(store, cfg, vendor, l, block)
	}
	if vendor == blocks.VendorCisco {
		return inv.resolveIOSBlocks(scope, device, text)
	}
	sc, dv := map[string][]byte{}, map[string][]byte{}
	for _, block := range blocks.KnownBlocksFor(vendor) {
		var err error
		if sc[block], err = text(blocks.ScopeLevel(scope), block); err != nil {
			return devices.Blocks{}, layers, err
		}
		if device != "" {
			if dv[block], err = text(blocks.DeviceLevel(device), block); err != nil {
				return devices.Blocks{}, layers, err
			}
		}
	}
	snmp, snmpLayers, err := policy.ResolveSNMPTexts(scope, device, sc[blocks.BlockSNMP], dv[blocks.BlockSNMP])
	if err != nil {
		return devices.Blocks{}, layers, err
	}
	system, systemLayers, err := policy.ResolveSystemTexts(scope, device, sc[blocks.BlockSystem], dv[blocks.BlockSystem])
	if err != nil {
		return devices.Blocks{}, layers, err
	}
	pol, polLayers, err := policy.ResolvePolicyOptionsTexts(scope, device, sc[blocks.BlockPolicyOptions], dv[blocks.BlockPolicyOptions])
	if err != nil {
		return devices.Blocks{}, layers, err
	}
	fw, fwLayers, err := policy.ResolveFirewallTexts(scope, device, sc[blocks.BlockFirewall], dv[blocks.BlockFirewall])
	if err != nil {
		return devices.Blocks{}, layers, err
	}
	layers = blockLayers{blocks.BlockSNMP: snmpLayers, blocks.BlockSystem: systemLayers, blocks.BlockPolicyOptions: polLayers,
		blocks.BlockFirewall: fwLayers}
	if snmp == nil && system == nil && pol == nil && fw == nil {
		return devices.Blocks{}, layers, nil
	}
	b := devices.Blocks{Scope: scope, SNMP: snmp, System: system, PolicyOptions: pol, Firewall: fw,
		SNMPLayer: blockLayer(snmpLayers), SystemLayer: blockLayer(systemLayers),
		Layers: map[string]devices.BlockLayer{blocks.BlockPolicyOptions: blockLayer(polLayers), blocks.BlockFirewall: blockLayer(fwLayers)}}
	// the layers as written, for the words of a refusal (the texts parsed
	// well: a layer with errors was refused above)
	if t := sc[blocks.BlockSNMP]; t != nil {
		b.ScopeSNMP, _ = blocks.Parse(string(t))
	}
	if t := dv[blocks.BlockSNMP]; t != nil {
		b.DeviceSNMP, _ = blocks.Parse(string(t))
	}
	if t := sc[blocks.BlockSystem]; t != nil {
		b.ScopeSystem, _ = blocks.ParseSystem(string(t))
	}
	if t := dv[blocks.BlockSystem]; t != nil {
		b.DeviceSystem, _ = blocks.ParseSystem(string(t))
	}
	if t := sc[blocks.BlockPolicyOptions]; t != nil {
		b.ScopePolicyOptions, _ = blocks.ParsePolicyOptions(string(t))
	}
	if t := dv[blocks.BlockPolicyOptions]; t != nil {
		b.DevicePolicyOptions, _ = blocks.ParsePolicyOptions(string(t))
	}
	if t := sc[blocks.BlockFirewall]; t != nil {
		b.ScopeFirewall, _ = blocks.ParseFirewall(string(t))
	}
	if t := dv[blocks.BlockFirewall]; t != nil {
		b.DeviceFirewall, _ = blocks.ParseFirewall(string(t))
	}
	if (snmp != nil && snmpLayers.Device) || (system != nil && systemLayers.Device) || (pol != nil && polLayers.Device) || (fw != nil && fwLayers.Device) {
		b.Device = device
	}
	return b, layers, nil
}

// resolveIOSBlocks is resolveBlocks for an IOS device: the snmp and system
// blocks of the scope and, for a device named, its own over them.
func (inv *invocation) resolveIOSBlocks(scope, device string, text func(blocks.Level, string) ([]byte, error)) (devices.Blocks, blockLayers, error) {
	layers := blockLayers{}
	sc, dv := map[string][]byte{}, map[string][]byte{}
	for _, block := range blocks.KnownBlocksFor(blocks.VendorCisco) {
		var err error
		if sc[block], err = text(blocks.ScopeLevel(scope), block); err != nil {
			return devices.Blocks{}, layers, err
		}
		if device != "" {
			if dv[block], err = text(blocks.DeviceLevel(device), block); err != nil {
				return devices.Blocks{}, layers, err
			}
		}
	}
	snmp, snmpLayers, err := policy.ResolveIOSSNMPTexts(scope, device, sc[blocks.BlockSNMP], dv[blocks.BlockSNMP])
	if err != nil {
		return devices.Blocks{}, layers, err
	}
	system, systemLayers, err := policy.ResolveIOSSystemTexts(scope, device, sc[blocks.BlockSystem], dv[blocks.BlockSystem])
	if err != nil {
		return devices.Blocks{}, layers, err
	}
	layers = blockLayers{blocks.BlockSNMP: snmpLayers, blocks.BlockSystem: systemLayers}
	if snmp == nil && system == nil {
		return devices.Blocks{}, layers, nil
	}
	b := devices.Blocks{Scope: scope, CiscoSNMP: snmp, CiscoSystem: system,
		SNMPLayer: blockLayer(snmpLayers), SystemLayer: blockLayer(systemLayers)}
	// the layers as written, for the words of a refusal (the texts parsed
	// well: a layer with errors was refused above)
	if t := sc[blocks.BlockSNMP]; t != nil {
		b.ScopeCiscoSNMP, _ = blocks.ParseIOSSNMP(string(t))
	}
	if t := dv[blocks.BlockSNMP]; t != nil {
		b.DeviceCiscoSNMP, _ = blocks.ParseIOSSNMP(string(t))
	}
	if t := sc[blocks.BlockSystem]; t != nil {
		b.ScopeCiscoSystem, _ = blocks.ParseIOSSystem(string(t))
	}
	if t := dv[blocks.BlockSystem]; t != nil {
		b.DeviceCiscoSystem, _ = blocks.ParseIOSSystem(string(t))
	}
	if (snmp != nil && snmpLayers.Device) || (system != nil && systemLayers.Device) {
		b.Device = device
	}
	return b, layers, nil
}

// logBlockReads logs a restricted caller's read of the strings of the
// blocks a render carries: the block's name, never a value. The scope's
// blocks are named scope/<vendor>/<block>, a device's own
// _devices/<device>/<vendor>/<block>. logRead is secretRead for a render
// that is shown, secretUse for one that is only compared or planned.
func (inv *invocation) logBlockReads(logRead func(kind, name string), b devices.Blocks, layers blockLayers, scope, device string) {
	vendor := blocks.VendorJuniper
	if b.CiscoSNMP != nil || b.CiscoSystem != nil {
		vendor = blocks.VendorCisco
	}
	// the blocks that hold a secret: the snmp block's strings and the system
	// block's NTP keys; the policy-options block holds none, so a read of it
	// is no secret's and is not logged
	secret := map[string]bool{
		blocks.BlockSNMP:   b.SNMP != nil || b.CiscoSNMP != nil,
		blocks.BlockSystem: b.System != nil && len(b.System.NTPKeys) > 0 || b.CiscoSystem != nil && len(b.CiscoSystem.NTPKeys) > 0,
	}
	for _, block := range blocks.KnownBlocksFor(vendor) {
		if !secret[block] {
			continue
		}
		if layers[block].Scope {
			logRead("block", scope+"/"+vendor+"/"+block)
		}
		if layers[block].Device {
			logRead("block", blocks.DevicesDir+"/"+strings.ToLower(device)+"/"+vendor+"/"+block)
		}
	}
}
