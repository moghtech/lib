import { fireEvent, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { ListPagination } from "../src/components/list-pagination";
import { renderWithProviders } from "./render";

const button = (name: string) =>
  screen.getByRole<HTMLButtonElement>("button", { name });

function renderPagination(page: number, count: number) {
  const setPage = vi.fn();
  const { container, unmount } = renderWithProviders(
    <ListPagination
      page={page}
      setPage={setPage}
      count={count}
      pageSize={10}
    />,
  );
  return { setPage, container, unmount };
}

describe("ListPagination", () => {
  it("renders nothing while everything fits on the first page", () => {
    const { container } = renderPagination(0, 9);
    expect(container.querySelector("button")).toBeNull();
  });

  it("keeps the same controls on every page", () => {
    for (const page of [0, 3, 12]) {
      const { container, unmount } = renderPagination(page, 10);
      const buttons = [...container.querySelectorAll("button")].map(
        (b) => b.getAttribute("aria-label") ?? b.textContent,
      );
      expect(buttons).toEqual([
        "First page",
        "Previous page",
        String(page + 1),
        "Next page",
      ]);
      unmount();
    }
  });

  it("moves between pages", () => {
    const { setPage } = renderPagination(3, 10);
    fireEvent.click(button("Next page"));
    expect(setPage).toHaveBeenLastCalledWith(4);
    fireEvent.click(button("Previous page"));
    expect(setPage).toHaveBeenLastCalledWith(2);
    fireEvent.click(button("First page"));
    expect(setPage).toHaveBeenLastCalledWith(0);
  });

  it("disables next on a partial last page", () => {
    renderPagination(2, 9);
    expect(button("Next page").disabled).toBe(true);
    expect(button("Previous page").disabled).toBe(false);
  });
});
