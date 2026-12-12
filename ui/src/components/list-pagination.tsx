import { Group, Pagination, PaginationRootProps } from "@mantine/core";

export interface ListPaginationProps extends Omit<
  Omit<Omit<PaginationRootProps, "total">, "value">,
  "onChange"
> {
  page: number;
  setPage: (page: number) => void;
  count: number;
  /** The number of entries in a full page */
  pageSize: number;
}

/**
 * Pagination controls for list calls.
 *
 * List calls carry no total, so only the current page number sits
 * between the arrows: a strip of page numbers would grow with each
 * page visited, moving the next arrow along under the pointer.
 */
export function ListPagination({
  page,
  setPage,
  count,
  pageSize,
  ...props
}: ListPaginationProps) {
  if (count < pageSize && page === 0) return null;
  return (
    <Pagination.Root
      total={count >= pageSize ? page + 2 : page + 1}
      value={page + 1}
      onChange={(page) => setPage(page - 1)}
      {...props}
    >
      <Group gap="0.2rem" justify="center" wrap="nowrap">
        <Pagination.First aria-label="First page" />
        <Pagination.Previous aria-label="Previous page" />
        <Pagination.Control active aria-current="page">
          {page + 1}
        </Pagination.Control>
        <Pagination.Next aria-label="Next page" />
      </Group>
    </Pagination.Root>
  );
}
