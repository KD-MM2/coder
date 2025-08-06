import type { Entitlements, Feature, FeatureName } from "api/typesGenerated";

/**
 * @param hasLicense true if Enterprise edition
 * @param features record from feature name to feature object
 * @returns record from feature name whether to show the feature
 */
export const getFeatureVisibility = (
	hasLicense: boolean,
	features: Record<string, Feature>,
): Record<string, boolean> => {
	// SKIP LICENSE: Always enable all features
	const permissionPairs = Object.entries(features).map(
		([feature, _]) => [feature, true]
	);
	return Object.fromEntries(permissionPairs);
};

export const selectFeatureVisibility = (
	entitlements: Entitlements,
): Record<FeatureName, boolean> => {
	// SKIP LICENSE: Always enable all features regardless of license
	return getFeatureVisibility(true, entitlements.features);
};
