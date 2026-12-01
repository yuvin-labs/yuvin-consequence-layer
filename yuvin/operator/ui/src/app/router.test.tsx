import { fireEvent, render, screen } from "@testing-library/react";
import {
  Link,
  MemoryRouter,
  NavLink,
  Route,
  Routes,
  useParams,
} from "./router";

function ConnectorDetail() {
  const { connectorId } = useParams<{ connectorId?: string }>();
  return (
    <section>
      <div>connector:{connectorId}</div>
      <Link to="/integrations">all connectors</Link>
    </section>
  );
}

function Directory() {
  return (
    <section>
      <NavLink to="/integrations" end className="directory-link">
        directory
      </NavLink>
    </section>
  );
}

test("local router resolves params, navigation, and active links", () => {
  render(
    <MemoryRouter initialEntries={["/integrations/stripe"]}>
      <Routes>
        <Route
          path="/integrations/:connectorId"
          element={<ConnectorDetail />}
        />
        <Route path="/integrations" element={<Directory />} />
      </Routes>
    </MemoryRouter>,
  );

  expect(screen.getByText("connector:stripe")).toBeInTheDocument();
  fireEvent.click(screen.getByRole("link", { name: "all connectors" }));
  expect(screen.getByRole("link", { name: "directory" })).toHaveClass(
    "active",
  );
});
