import type { ComponentProps } from 'react';
import { Slot } from '@radix-ui/react-slot';
import { cva, type VariantProps } from 'class-variance-authority';
import { cn } from '../../lib/utils';

// Based on the shadcn/ui New York button, with the variants used by this console.
const buttonVariants = cva(
  'inline-flex shrink-0 items-center justify-center gap-2 whitespace-nowrap rounded-md text-sm font-medium transition-colors focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring disabled:pointer-events-none disabled:opacity-50 [&_svg]:pointer-events-none [&_svg]:shrink-0',
  {
    variants: {
      variant: {
        default: 'border-0 bg-primary text-primary-foreground hover:bg-primary/90',
        outline: 'border border-solid border-input bg-background text-foreground hover:bg-accent hover:text-accent-foreground',
        ghost: 'border-0 bg-transparent text-foreground hover:bg-accent hover:text-accent-foreground',
        link: 'border-0 bg-transparent text-primary underline-offset-4 hover:underline',
      },
      size: {
        default: 'h-9 px-4',
        sm: 'h-8 gap-1.5 px-3',
        lg: 'h-11 px-6',
        icon: 'size-8 p-0',
      },
    },
    defaultVariants: { variant: 'default', size: 'default' },
  },
);

type ButtonProps = ComponentProps<'button'> & VariantProps<typeof buttonVariants> & { asChild?: boolean };

export function Button({ asChild = false, variant, size, className, type, ...props }: ButtonProps) {
  const Component = asChild ? Slot : 'button';
  return <Component
    data-slot="button"
    type={asChild ? type : (type ?? 'button')}
    className={cn(buttonVariants({ variant, size }), className)}
    {...props}
  />;
}
