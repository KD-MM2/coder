import { getFeatureVisibility } from "./entitlements";

describe("getFeatureVisibility", () => {
	// SKIP LICENSE: All tests updated to reflect license bypass
	it("always returns true for all features (license skipped)", () => {
		const result = getFeatureVisibility(false, {
			audit_log: { entitlement: "entitled", enabled: true },
		});
		expect(result).toEqual(expect.objectContaining({ audit_log: true }));
	});
	it("always returns true even for disabled features (license skipped)", () => {
		const result = getFeatureVisibility(true, {
			audit_log: { entitlement: "entitled", enabled: false },
		});
		expect(result).toEqual(expect.objectContaining({ audit_log: true }));
	});
	it("always returns true even for not entitled features (license skipped)", () => {
		const result = getFeatureVisibility(true, {
			audit_log: { entitlement: "not_entitled", enabled: true },
		});
		expect(result).toEqual(expect.objectContaining({ audit_log: true }));
	});
	it("returns true for a feature that is in grace period", () => {
		const result = getFeatureVisibility(true, {
			audit_log: { entitlement: "grace_period", enabled: true },
		});
		expect(result).toEqual(expect.objectContaining({ audit_log: true }));
	});
	it("returns true for a feature that is in entitled", () => {
		const result = getFeatureVisibility(true, {
			audit_log: { entitlement: "entitled", enabled: true },
		});
		expect(result).toEqual(expect.objectContaining({ audit_log: true }));
	});
});
