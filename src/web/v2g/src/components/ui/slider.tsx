import { Slider as SliderPrimitive } from "@base-ui/react/slider";
import { cn } from "@/lib/utils";

function Slider({
  className,
  defaultValue,
  value,
  min = 0,
  max = 100,
  valueBubble = false,
  "aria-label": ariaLabel,
  ...props
}: SliderPrimitive.Root.Props & {
  "aria-label"?: string;
  valueBubble?: boolean;
}) {
  const _values = Array.isArray(value)
    ? value
    : Array.isArray(defaultValue)
      ? defaultValue
      : [min, max];

  return (
    <SliderPrimitive.Root
      className={cn("data-horizontal:w-full data-vertical:h-full", className)}
      data-slot="slider"
      defaultValue={defaultValue}
      value={value}
      min={min}
      max={max}
      thumbAlignment="edge"
      {...props}
    >
      <SliderPrimitive.Control className="group/slider relative flex w-full cursor-pointer touch-none items-center py-2 select-none data-disabled:cursor-not-allowed data-disabled:opacity-50 data-vertical:h-full data-vertical:min-h-40 data-vertical:w-auto data-vertical:flex-col">
        <SliderPrimitive.Track
          data-slot="slider-track"
          className={cn(
            "relative grow overflow-hidden rounded-full bg-[var(--cb-line-2)]/55 select-none data-vertical:h-full",
            valueBubble
              ? "data-horizontal:h-2.5 data-horizontal:w-full data-vertical:w-2.5"
              : "data-horizontal:h-1.5 data-horizontal:w-full data-vertical:w-1.5",
          )}
        >
          <SliderPrimitive.Indicator
            data-slot="slider-range"
            className="rounded-full bg-primary select-none data-horizontal:h-full data-vertical:w-full"
          />
        </SliderPrimitive.Track>
        {Array.from({ length: _values.length }, (_, index) => (
          <SliderPrimitive.Thumb
            data-slot="slider-thumb"
            aria-label={ariaLabel}
            key={index}
            className={cn(
              "group/thumb relative block shrink-0 rounded-full border border-primary/70 bg-card shadow-sm ring-ring/35 transition-[box-shadow,border-color] select-none after:absolute after:-inset-2 hover:ring-3 focus-visible:ring-3 focus-visible:outline-hidden active:ring-4 disabled:pointer-events-none disabled:opacity-50",
              valueBubble ? "size-4 border-2 border-primary" : "size-3.5",
            )}
          >
            {valueBubble && (
              <span
                aria-hidden="true"
                className="pointer-events-none absolute -top-7 left-1/2 -translate-x-1/2 rounded-md bg-foreground px-1.5 py-0.5 font-mono text-xs font-semibold text-background opacity-0 shadow-sm transition-opacity duration-100 group-hover/slider:opacity-100 group-active/thumb:opacity-100 group-focus-visible/thumb:opacity-100"
              >
                {_values[index]}
              </span>
            )}
          </SliderPrimitive.Thumb>
        ))}
      </SliderPrimitive.Control>
    </SliderPrimitive.Root>
  );
}

export { Slider };
