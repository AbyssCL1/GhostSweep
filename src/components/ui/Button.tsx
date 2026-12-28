import { forwardRef } from "react";
import { cva } from "class-variance-authority";
import type { VariantProps } from "class-variance-authority";
import type { ButtonHTMLAttributes } from "react";
import { cn } from "../../lib/hooks";

export const buttonVariants = cva(
  "akn-icon-trigger inline-flex items-center justify-center gap-2 whitespace-nowrap rounded-md font-medium transition-[color,background-color,border-color,transform] duration-100 ease-out disabled:pointer-events-none disabled:opacity-45 cursor-pointer select-none",
  {
    variants: {
      variant: {
        primary:
          "bg-accent text-accent-ink hover:bg-accent-hover active:scale-[0.97]",
        secondary:
          "border border-line-strong bg-raised text-ink hover:bg-hover active:scale-[0.97]",
        ghost:
          "text-ink-soft hover:bg-hover hover:text-ink active:scale-[0.97]",
        danger:
          "bg-danger text-white hover:bg-danger-hover active:scale-[0.97]",
        "danger-ghost":
          "text-danger hover:bg-danger-soft active:scale-[0.97]",
      },
      size: {
        sm: "h-8 px-3 text-[13px] coarse:h-10",
        md: "h-9 px-4 text-sm coarse:h-11",
        icon: "size-9 p-0 active:scale-[0.94] coarse:size-11",
        "icon-sm":
          "size-7 p-0 [&_svg]:size-3.5 active:scale-[0.94] coarse:size-10",
      },
    },
    defaultVariants: {
      variant: "secondary",
      size: "md",
    },
  },
);

export interface ButtonProps
  extends ButtonHTMLAttributes<HTMLButtonElement>,
    VariantProps<typeof buttonVariants> {}

export const Button = forwardRef<HTMLButtonElement, ButtonProps>(
  function Button({ className, variant, size, type = "button", ...props }, ref) {
    return (
      <button
        ref={ref}
        type={type}
        className={cn(buttonVariants({ variant, size }), className)}
        {...props}
      />
    );
  },
);
