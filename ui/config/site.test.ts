import { afterEach, describe, expect, it, vi } from "vitest";

describe("siteConfig", () => {
  afterEach(() => {
    vi.unstubAllEnvs();
    vi.resetModules();
  });

  it("names the open-source application Prooflane Local Server", async () => {
    // Given
    vi.stubEnv("UI_CLOUD_ENABLED", "false");

    // When
    const { siteConfig } = await import("./site");

    // Then
    expect(siteConfig.name).toBe("Prooflane Local Server");
  });

  it("keeps the Prooflane Cloud name in Cloud", async () => {
    // Given
    vi.stubEnv("UI_CLOUD_ENABLED", "true");

    // When
    const { siteConfig } = await import("./site");

    // Then
    expect(siteConfig.name).toBe("Prooflane Cloud");
  });
});
