"use client";
import { useState } from "react";

export default function Billing() {
  const [key] = useState(process.env.STRIPE_SECRET_KEY);
  return <div dangerouslySetInnerHTML={{ __html: `<b>${key}</b>` }} />;
}
