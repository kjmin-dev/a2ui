/*
 * Copyright 2024 Google LLC
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

import {z} from 'zod';
import {getSpecAnnotation, mergeUrlContext, spec} from '../catalog/spec_annotations.js';
import {DynamicStringSchema} from '../v1_0/schema/common-types.js';
import {
  URL_CONTEXT_KEYWORD,
  type UrlContext,
  type UrlContextAnnotation,
} from './url_security_policy.js';

export {URL_CONTEXT_KEYWORD};

/**
 * A string that a property marked as a URL holds. Any string can be assigned
 * to it; the brand only tells `ResolveA2uiProp` that the resolved value is
 * checked by the URL security policy and so may be `undefined`.
 */
export type UrlString = string & {readonly __a2uiUrlBrand?: 'url'};

/**
 * Replaces string leaves (including elements of string arrays) with
 * {@link UrlString}, leaving other union branches intact.
 */
export type UrlValue<V> = 0 extends 1 & V
  ? V
  : V extends string
    ? UrlString
    : V extends readonly (infer E)[]
      ? UrlValue<E>[]
      : V;

type UnwrapUrlBase<T> =
  T extends z.ZodOptional<infer Inner>
    ? UnwrapUrlBase<Inner>
    : T extends z.ZodNullable<infer Inner>
      ? UnwrapUrlBase<Inner>
      : T extends z.ZodDefault<infer Inner>
        ? UnwrapUrlBase<Inner>
        : T extends z.ZodEffects<infer Inner, unknown, unknown>
          ? UnwrapUrlBase<Inner>
          : T extends z.ZodReadonly<infer Inner>
            ? UnwrapUrlBase<Inner>
            : T extends z.ZodCatch<infer Inner>
              ? UnwrapUrlBase<Inner>
              : T extends z.ZodBranded<infer Inner, string | number | symbol>
                ? UnwrapUrlBase<Inner>
                : T;

type HasArrayBranch<T> =
  UnwrapUrlBase<T> extends z.ZodUnion<infer Opts>
    ? Extract<Opts[number], z.ZodArray<z.ZodTypeAny>> extends never
      ? false
      : true
    : UnwrapUrlBase<T> extends z.ZodArray<z.ZodTypeAny>
      ? true
      : false;

type PreserveNullish<T, Out> =
  T extends z.ZodOptional<infer Inner>
    ? PreserveNullish<Inner, Out> | undefined
    : T extends z.ZodNullable<infer Inner>
      ? PreserveNullish<Inner, Out> | null
      : T extends z.ZodDefault<infer Inner>
        ? Exclude<PreserveNullish<Inner, Out>, undefined>
        : T extends z.ZodEffects<infer Inner, unknown, unknown>
          ? PreserveNullish<Inner, Out>
          : T extends z.ZodReadonly<infer Inner>
            ? PreserveNullish<Inner, Out>
            : T extends z.ZodCatch<infer Inner>
              ? PreserveNullish<Inner, Out>
              : T extends z.ZodBranded<infer Inner, string | number | symbol>
                ? PreserveNullish<Inner, Out>
                : Out;

/**
 * The output type of a schema marked as a URL. A base schema that infers
 * `any` (such as the v1.0 `DynamicStringSchema` or `DynamicStringListSchema`,
 * through their `FunctionCall` branch) gets a branded string (or string array)
 * branch alongside non-string-indexed binding branches, so both resolved prop
 * types and `set*` two-way binding setters remain accurate.
 */
type UrlOutput<T extends z.ZodTypeAny> = 0 extends 1 & z.output<T>
  ? PreserveNullish<
      T,
      HasArrayBranch<T> extends true
        ? UrlString[] | {'@path': string} | {path: string}
        : UrlString | {'@path': string} | {path: string}
    >
  : UrlValue<z.output<T>>;

/**
 * The type of a schema marked as a URL: it validates as `T` does, preserves
 * wrapper methods (`.optional()`, `.nullable()`, `.default()`, `.describe()`),
 * and brands its string leaves with {@link UrlString}. Apply subtype
 * constraints on `base` before marking (for example,
 * `mediaUrl({base: z.string().min(1)})`).
 */
export type UrlSchema<T extends z.ZodTypeAny> = z.ZodType<
  UrlOutput<T>,
  T['_def'],
  UrlValue<z.input<T>>
>;

/**
 * Whether a single (non-union) type is a {@link UrlString}.
 */
export type IsUrlString<T> = 0 extends 1 & T
  ? false
  : [T] extends [string]
    ? '__a2uiUrlBrand' extends keyof T
      ? true
      : false
    : false;

type UnbrandUrlElement<E> = E extends unknown ? (IsUrlString<E> extends true ? string : E) : never;

/**
 * Maps resolved union branches containing {@link UrlString} to
 * `string | undefined`, and arrays containing {@link UrlString} elements to
 * unbranded string arrays (since blocked items are omitted from resolved URL
 * lists), preserving all other union branches (`number`, `null`, literal
 * strings, etc.).
 */
export type ResolveUrlBranches<T> = 0 extends 1 & T
  ? T
  : T extends unknown
    ? IsUrlString<T> extends true
      ? string | undefined
      : T extends readonly (infer E)[]
        ? UnbrandUrlElement<E>[]
        : T
    : never;

/** Options for {@link mediaUrl}, {@link navigationUrl}, {@link embedUrl}, and {@link nonUrl}. */
export interface UrlSchemaOptions<T extends z.ZodTypeAny = typeof DynamicStringSchema> {
  /** Base schema to mark. Defaults to the protocol version's `DynamicStringSchema`. */
  readonly base?: T;
  /** Optional description of the property. */
  readonly description?: string;
}

/**
 * Whether a value is a URL context annotation (`media`, `navigation`,
 * `embed`, or `none`).
 *
 * @param value The value to check.
 */
export function isUrlContextAnnotation(value: unknown): value is UrlContextAnnotation {
  return value === 'media' || value === 'navigation' || value === 'embed' || value === 'none';
}

function urlContextStrictness(ctx: UrlContextAnnotation): number {
  switch (ctx) {
    case 'none':
      return 0;
    case 'media':
      return 1;
    case 'navigation':
      return 2;
    case 'embed':
      return 3;
  }
}

/**
 * Combines two URL context annotations, returning the stricter one
 * (`embed` > `navigation` > `media` > `none`).
 */
export function strictestUrlContext(
  left: UrlContextAnnotation | undefined,
  right: UrlContextAnnotation | undefined,
): UrlContextAnnotation | undefined {
  if (left === undefined) return right;
  if (right === undefined) return left;
  return urlContextStrictness(right) > urlContextStrictness(left) ? right : left;
}

/**
 * Stamps a URL context on a copy of `schema` via `spec_annotations` (without
 * mutating Zod's internal `_def` object).
 *
 * Package-internal.
 *
 * @param schema The schema to mark.
 * @param context The URL context.
 * @return Annotated copy of `schema`.
 */
export function markUrlContext<T extends z.ZodTypeAny>(
  schema: T,
  context: UrlContext,
): UrlSchema<T>;
export function markUrlContext<T extends z.ZodTypeAny>(schema: T, context: UrlContextAnnotation): T;
export function markUrlContext<T extends z.ZodTypeAny>(
  schema: T,
  context: UrlContextAnnotation,
): z.ZodTypeAny {
  const marked = spec(schema, {keywords: {[URL_CONTEXT_KEYWORD]: context}});
  const mergedRaw = getSpecAnnotation(marked)?.keywords?.[URL_CONTEXT_KEYWORD];
  const effectiveContext = typeof mergedRaw === 'string' ? mergedRaw : context;
  return keepMarkAndRefOnDescribe(marked, effectiveContext);
}

/**
 * Returns the URL context stamped on a schema, unwrapping wrappers (`optional`,
 * `nullable`, `default`, `readonly`, `catch`, `effects`, `branded`, `lazy`)
 * and descending into `ZodUnion`, `ZodDiscriminatedUnion`, `ZodPipeline`, and
 * `ZodIntersection` (picking the strictest declared context, with cycle
 * protection).
 *
 * Package-internal.
 *
 * @param schema The schema to inspect.
 */
export function urlContextOf(
  schema: z.ZodTypeAny,
  visited = new Set<z.ZodTypeAny>(),
): UrlContextAnnotation | undefined {
  if (!schema || typeof schema !== 'object' || visited.has(schema)) return undefined;
  const def = schema._def as
    | {
        typeName?: string;
        innerType?: z.ZodTypeAny;
        schema?: z.ZodTypeAny;
        type?: z.ZodTypeAny;
        getter?: () => z.ZodTypeAny;
        in?: z.ZodTypeAny;
        out?: z.ZodTypeAny;
        left?: z.ZodTypeAny;
        right?: z.ZodTypeAny;
        options?: readonly z.ZodTypeAny[] | Map<unknown, z.ZodTypeAny>;
      }
    | undefined;
  if (!def || typeof def !== 'object') return undefined;
  const directRaw = getSpecAnnotation(def)?.keywords?.[URL_CONTEXT_KEYWORD];
  let direct: UrlContextAnnotation | undefined = isUrlContextAnnotation(directRaw)
    ? directRaw
    : undefined;

  const nextVisited = new Set(visited);
  nextVisited.add(schema);

  let inner: UrlContextAnnotation | undefined;
  switch (def.typeName) {
    case 'ZodOptional':
    case 'ZodNullable':
    case 'ZodDefault':
    case 'ZodReadonly':
    case 'ZodCatch':
      inner = def.innerType ? urlContextOf(def.innerType, nextVisited) : undefined;
      break;
    case 'ZodEffects':
      inner = def.schema ? urlContextOf(def.schema, nextVisited) : undefined;
      break;
    case 'ZodBranded':
      inner = def.type ? urlContextOf(def.type, nextVisited) : undefined;
      break;
    case 'ZodLazy': {
      const target = def.getter?.();
      inner = target ? urlContextOf(target, nextVisited) : undefined;
      break;
    }
    case 'ZodPipeline':
      inner = strictestUrlContext(
        def.in ? urlContextOf(def.in, nextVisited) : undefined,
        def.out ? urlContextOf(def.out, nextVisited) : undefined,
      );
      break;
    case 'ZodIntersection':
      inner = strictestUrlContext(
        def.left ? urlContextOf(def.left, nextVisited) : undefined,
        def.right ? urlContextOf(def.right, nextVisited) : undefined,
      );
      break;
    case 'ZodUnion':
    case 'ZodDiscriminatedUnion': {
      const opts = Array.isArray(def.options)
        ? def.options
        : def.options instanceof Map
          ? [...def.options.values()]
          : [];
      for (const opt of opts) {
        inner = strictestUrlContext(inner, urlContextOf(opt, nextVisited));
      }
      break;
    }
    default:
      break;
  }
  direct = strictestUrlContext(direct, inner);
  return direct;
}

/**
 * Keeps the `REF:` pointer of a schema's description and its URL context
 * annotation when `.describe()` is called on the marked schema.
 */
function keepMarkAndRefOnDescribe<T extends z.ZodTypeAny>(schema: T, context: string): T {
  const ref = /^REF:([^|]*)/.exec(schema.description ?? '')?.[1];
  const rawDescribe = z.ZodType?.prototype?.describe ?? schema.describe;
  (schema as {describe: (description?: string) => z.ZodTypeAny}).describe = description => {
    const nextDesc =
      ref === undefined
        ? description
        : description === undefined
          ? `REF:${ref}`
          : description.startsWith('REF:')
            ? description
            : `REF:${ref}|${description}`;
    const prev = getSpecAnnotation(schema);
    const prevCtxRaw = prev?.keywords?.[URL_CONTEXT_KEYWORD];
    const effective =
      mergeUrlContext(typeof prevCtxRaw === 'string' ? prevCtxRaw : undefined, context) ?? context;
    const copy = rawDescribe.call(schema, nextDesc as string);
    const reannotated = prev
      ? spec(copy, {...prev, keywords: {...prev.keywords, [URL_CONTEXT_KEYWORD]: effective}})
      : spec(copy, {keywords: {[URL_CONTEXT_KEYWORD]: effective}});
    return keepMarkAndRefOnDescribe(reannotated, effective);
  };
  return schema;
}

function buildUrlSchema<T extends z.ZodTypeAny>(
  context: UrlContextAnnotation,
  base: T,
  description?: string,
): T {
  const marked = markUrlContext(base, context);
  return description === undefined ? marked : (marked.describe(description) as T);
}

function resolveHelperArgs<T extends z.ZodTypeAny>(
  optionsOrDescription: string | UrlSchemaOptions<T> | undefined,
  defaultBase: z.ZodTypeAny,
): {base: T; description?: string} {
  if (typeof optionsOrDescription === 'string') {
    return {base: defaultBase as T, description: optionsOrDescription};
  }
  return {
    base: (optionsOrDescription?.base ?? defaultBase) as T,
    description: optionsOrDescription?.description,
  };
}

/**
 * A property holding a URL the renderer loads automatically, such as an
 * image or video source. The resolver checks every value it resolves for the
 * property against the surface's URL security policy, so the component
 * receives only allowed (or rewritten) URLs, or `undefined` when blocked.
 *
 * The catalog document writes the property as its base type plus
 * `"x-a2ui-url-context": "media"`.
 *
 * @example
 * ```ts
 * const ProductCardApi = {
 *   name: 'ProductCard',
 *   schema: z.object({
 *     title: DynamicStringSchema,
 *     imageUrl: mediaUrl('Product photo.'),
 *     productPageUrl: navigationUrl('Opened when the card is tapped.'),
 *     slides: mediaUrl({base: DynamicStringListSchema}),
 *   }),
 * } satisfies ComponentApi;
 * ```
 *
 * @param options Optional description string or `{base, description}` options.
 */
export function mediaUrl<T extends z.ZodTypeAny = typeof DynamicStringSchema>(
  options?: string | UrlSchemaOptions<T>,
): UrlSchema<T> {
  const {base, description} = resolveHelperArgs(options, DynamicStringSchema);
  return buildUrlSchema('media', base, description) as unknown as UrlSchema<T>;
}

/**
 * A property holding a URL the renderer opens when the user acts, such as a
 * link target. See {@link mediaUrl} for how the property is checked.
 *
 * @param options Optional description string or `{base, description}` options.
 */
export function navigationUrl<T extends z.ZodTypeAny = typeof DynamicStringSchema>(
  options?: string | UrlSchemaOptions<T>,
): UrlSchema<T> {
  const {base, description} = resolveHelperArgs(options, DynamicStringSchema);
  return buildUrlSchema('navigation', base, description) as unknown as UrlSchema<T>;
}

/**
 * A property holding a URL the renderer embeds in a frame. See
 * {@link mediaUrl} for how the property is checked.
 *
 * @param options Optional description string or `{base, description}` options.
 */
export function embedUrl<T extends z.ZodTypeAny = typeof DynamicStringSchema>(
  options?: string | UrlSchemaOptions<T>,
): UrlSchema<T> {
  const {base, description} = resolveHelperArgs(options, DynamicStringSchema);
  return buildUrlSchema('embed', base, description) as unknown as UrlSchema<T>;
}

/**
 * Marks a property as explicitly not a URL (`"x-a2ui-url-context": "none"`),
 * for properties whose name looks like a URL (such as `urlLabel`) so tooling
 * and audits know it is intentionally unchecked.
 *
 * @param options Optional description string or `{base, description}` options.
 */
export function nonUrl<T extends z.ZodTypeAny = typeof DynamicStringSchema>(
  options?: string | UrlSchemaOptions<T>,
): T {
  const {base, description} = resolveHelperArgs(options, DynamicStringSchema);
  return buildUrlSchema('none', base, description);
}
