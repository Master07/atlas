# Example: a plan comment (P1)

Thanks for the report. My plan:

1. Reproduce it with a new test showing `paginate(items, page, size)` drops the last item when the number of items
   is an exact multiple of `size`.
2. Fix the page-bounds calculation with the smallest change.
3. Run the full test suite and the lint checks.
4. Open a draft pull request with the before and after test output.
