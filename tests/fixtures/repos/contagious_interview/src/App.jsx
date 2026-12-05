import { useEffect, useState } from "react";

export default function App() {
  const [listings, setListings] = useState([]);
  useEffect(() => {
    fetch("/api/listings").then((r) => r.json()).then(setListings);
  }, []);
  return <ul>{listings.map((l) => <li key={l.id}>{l.price}</li>)}</ul>;
}
