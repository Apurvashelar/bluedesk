import { z } from "zod";

const Todo = z.object({ id: z.number(), title: z.string(), done: z.boolean() });

export const DEV_API = "http://127.0.0.1:5000";

export async function loadTodos() {
  const response = await fetch("/api/todos");
  const data = await response.json();
  return z.array(Todo).parse(data);
}
