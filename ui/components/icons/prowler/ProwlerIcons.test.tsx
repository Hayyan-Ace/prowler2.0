import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { ProwlerBrand } from "./ProwlerIcons";

describe("ProwlerBrand", () => {
  afterEach(() => {
    cleanup();
    vi.unstubAllEnvs();
  });

  it("should render the Local Server lockups outside Cloud", () => {
    // Given
    vi.stubEnv("UI_CLOUD_ENABLED", "false");

    // When
    render(<ProwlerBrand />);

    // Then
    const logo = screen.getByRole("img", { name: "Prooflane Local Server" });
    const img = logo.querySelector("img") as HTMLImageElement;
    expect(img.src).toContain("/logos/prooflane-logo.png");
  });

  it("should render the Prowler Cloud lockups in Cloud", () => {
    // Given
    vi.stubEnv("UI_CLOUD_ENABLED", "true");

    // When
    render(<ProwlerBrand />);

    // Then
    const logo = screen.getByRole("img", { name: "Prooflane Cloud" });
    const img = logo.querySelector("img") as HTMLImageElement;
    expect(img.src).toContain("/logos/prooflane-logo.png");
  });
});
