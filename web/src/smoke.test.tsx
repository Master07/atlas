import { render } from "@testing-library/preact";
import { expect, test } from "vitest";
test("renders text as text, never as HTML", () => {
  const {
    container
  } = render(<p>
    {"<img src=x onerror=alert(1)>"}
  </p>);
  expect(container.querySelector("img")).toBeNull();
  expect(container.textContent).toContain("<img");
});
