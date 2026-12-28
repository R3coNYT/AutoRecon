import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { Select } from "./Select";

const onChange = vi.fn();
beforeEach(() => {
  onChange.mockReset();
  render(
    <>
      <label htmlFor="fruit">Fruit</label>
      <Select
        id="fruit"
        value="b"
        options={[
          { value: "a", label: "Apple" },
          { value: "b", label: "Banana" },
          { value: "c", label: "Cherry" },
        ]}
        onChange={onChange}
      />
    </>,
  );
});
afterEach(cleanup);
const box = () => screen.getByLabelText("Fruit");
const key = (name: string) => fireEvent.keyDown(box(), { key: name });

it("picks an option with the mouse", () => {
  expect(box().textContent).toBe("Banana");
  fireEvent.click(box());
  fireEvent.click(screen.getByRole("option", { name: "Cherry" }));
  expect(onChange).toHaveBeenCalledWith("c");
  expect(screen.queryByRole("listbox")).toBeNull();
});

it("opens on the current value and moves with the arrows", () => {
  key("ArrowDown");
  key("ArrowDown");
  key("ArrowDown");
  key("Enter");
  expect(onChange).toHaveBeenCalledWith("c");
});

it("jumps to a typed letter", () => {
  key("a");
  key("Enter");
  expect(onChange).toHaveBeenCalledWith("a");
});

it("closes without changing anything on Escape or an outside click", () => {
  key("Enter");
  key("Escape");
  expect(screen.queryByRole("listbox")).toBeNull();
  key("Enter");
  fireEvent.pointerDown(document.body);
  expect(screen.queryByRole("listbox")).toBeNull();
  expect(onChange).not.toHaveBeenCalled();
});
