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

import * as assert from 'node:assert';
import {describe, it} from 'node:test';

import {z} from 'zod';

import {basicCatalog} from '../catalogs/basic/v1/catalog.js';
import {
  A2uiCatalogError,
  A2uiExpressionError,
  A2uiUrlBlockedError,
  AllowlistUrlSecurityPolicy,
  Catalog,
  ComponentContext,
  ComponentModel,
  createFunctionImplementation,
  DataContext,
  DataModel,
  GenericBinder,
  getValue,
  embedUrl,
  mapErrorToRendererMessage,
  mediaUrl,
  MessageProcessor,
  NodeResolver,
  PermissiveUrlSecurityPolicy,
  ResolvedBinding,
  SurfaceModel,
  type A2uiErrorPayload,
  type A2uiWarningPayload,
  type ComponentApi,
  type UrlCheckInfo,
  type UrlContext,
  type ResolveA2uiProp,
  type ResolveA2uiProps,
  type UrlSecurityPolicy,
} from '../index.js';
import {ImageApi as v1ImageApi} from '../catalogs/basic/v1/components/basic_components.js';
import {ImageApi as v09ImageApi} from '../v0_9/basic_catalog/components/basic_components.js';
import {basicCatalog as v09BasicCatalog} from '../v0_9/basic_catalog/catalog.js';
import {executeOpenUrl} from '../common/basic_functions.js';
import {
  DataBindingSchema,
  DynamicStringListSchema,
  DynamicStringSchema,
} from '../v1_0/schema/common-types.js';

const BASIC_ID = 'https://a2ui.org/specification/v1_0/catalogs/basic/catalog.json';
const CUSTOM_ID = 'https://example.com/custom/catalog.json';

const ProductCardApi = {
  name: 'ProductCard',
  schema: z.object({
    title: z.string().optional(),
    imageUrl: mediaUrl('Product photo.'),
    items: z.array(z.object({thumbUrl: mediaUrl(), label: z.string()})).optional(),
    tileUrl: z.string().optional(),
  }),
} satisfies ComponentApi;

const customCatalog = new Catalog(CUSTOM_ID, '1.0', [ProductCardApi]);

/** A policy that records what it sees and allows only `cdn.example.com`. */
class RecordingPolicy implements UrlSecurityPolicy {
  readonly calls: Array<{url: string; context: UrlContext; info?: UrlCheckInfo}> = [];
  private readonly inner = new AllowlistUrlSecurityPolicy({media: ['cdn.example.com']});
  sanitizeUrl(url: string, context: UrlContext, info?: UrlCheckInfo) {
    this.calls.push({url, context, info});
    return this.inner.sanitizeUrl(url, context, info);
  }
}

function createProcessor(urlSecurityPolicy?: UrlSecurityPolicy, extra = {}) {
  const errors: A2uiErrorPayload[] = [];
  const catalogs: Catalog<any>[] = [basicCatalog, customCatalog];
  const processor = new MessageProcessor<ComponentApi>(catalogs, undefined, {
    urlSecurityPolicy,
    ...extra,
  });
  return {processor, errors};
}

function createSurface(
  processor: MessageProcessor<any>,
  components: Array<Record<string, unknown>>,
  options: {catalogId?: string; dataModel?: Record<string, unknown>} = {},
) {
  processor.processMessages([
    {
      version: '1.0',
      createSurface: {surfaceId: 's1', catalogId: options.catalogId ?? BASIC_ID},
    },
    {version: '1.0', updateComponents: {surfaceId: 's1', components}},
    ...(options.dataModel
      ? [{version: '1.0', updateDataModel: {surfaceId: 's1', path: '/', value: options.dataModel}}]
      : []),
  ] as never);
  const surface = processor.model.getSurface('s1')!;
  const warnings: A2uiWarningPayload[] = [];
  const errors: A2uiErrorPayload[] = [];
  surface.onWarning.subscribe(w => {
    warnings.push(w);
  });
  surface.onError.subscribe(e => {
    errors.push(e);
  });
  return {surface, warnings, errors};
}

function bind(surface: SurfaceModel<any>, componentId: string) {
  const model = surface.componentsModel.get(componentId)!;
  const api = model.catalog.components.get(model.type)!;
  const binder = new GenericBinder<any>(new ComponentContext(surface, componentId), api.schema);
  binder.subscribe(() => {});
  return binder;
}

const flush = () => new Promise(resolve => setTimeout(resolve, 0));

function surfaceWithPolicy(catalog: Catalog<any>, urlSecurityPolicy: UrlSecurityPolicy) {
  return new SurfaceModel(
    's',
    catalog,
    undefined,
    undefined,
    false,
    undefined,
    undefined,
    undefined,
    undefined,
    undefined,
    {urlSecurityPolicy},
  );
}

describe('URL security policy plumbing', () => {
  it('gives every surface the processor policy', () => {
    const policy = new RecordingPolicy();
    const {processor} = createProcessor(policy);
    const {surface} = createSurface(processor, [{id: 'root', component: 'Text', text: 'hi'}]);
    assert.strictEqual(surface.urlSecurityPolicy, policy);
  });

  it('defaults to the permissive policy', () => {
    const {processor} = createProcessor();
    const {surface} = createSurface(processor, [{id: 'root', component: 'Text', text: 'hi'}]);
    assert.ok(surface.urlSecurityPolicy instanceof PermissiveUrlSecurityPolicy);
    const standalone = new SurfaceModel('x', basicCatalog);
    assert.ok(standalone.urlSecurityPolicy instanceof PermissiveUrlSecurityPolicy);
    assert.strictEqual(
      standalone.sanitizeUrl('https://any.example/', 'media'),
      'https://any.example/',
    );
    assert.strictEqual(standalone.sanitizeUrl('javascript:alert(1)', 'navigation'), undefined);
  });

  it('fills in the component details on ComponentContext.sanitizeUrl', () => {
    const policy = new RecordingPolicy();
    const {processor} = createProcessor(policy);
    const {surface} = createSurface(processor, [{id: 'root', component: 'Text', text: 'hi'}]);
    const context = new ComponentContext(surface, 'root');
    assert.strictEqual(
      context.sanitizeUrl('https://cdn.example.com/t.png', 'media', {propertyName: 'tile'}),
      'https://cdn.example.com/t.png',
    );
    assert.deepStrictEqual(policy.calls.at(-1), {
      url: 'https://cdn.example.com/t.png',
      context: 'media',
      info: {
        catalogId: BASIC_ID,
        componentType: 'Text',
        componentId: 'root',
        propertyName: 'tile',
        surfaceId: 's1',
      },
    });
  });

  it('applies the default policy on a DataContext without a surface', () => {
    const ctx = new DataContext(new DataModel({}), '/');
    assert.strictEqual(
      ctx.sanitizeUrl('https://any.example/', 'navigation'),
      'https://any.example/',
    );
    assert.strictEqual(ctx.sanitizeUrl('javascript:alert(1)', 'navigation'), undefined);
  });

  it('reports a blocked URL once as a URL_BLOCKED warning', async () => {
    const {processor} = createProcessor(new RecordingPolicy());
    const {surface, warnings} = createSurface(processor, [
      {id: 'root', component: 'Text', text: 'hi'},
    ]);
    const context = new ComponentContext(surface, 'root');
    context.sanitizeUrl('https://evil.example/a.png', 'media', {propertyName: 'p'});
    context.sanitizeUrl('https://evil.example/a.png', 'media', {propertyName: 'p'});
    await flush();
    assert.strictEqual(warnings.length, 1);
    assert.strictEqual(warnings[0].code, 'URL_BLOCKED');
    assert.strictEqual(warnings[0]['redactedUrl'], 'https://evil.example');
    assert.strictEqual(warnings[0]['url'], undefined);
    assert.strictEqual(warnings[0]['componentId'], 'root');
    assert.strictEqual(warnings[0].surfaceId, 's1');
  });

  it('drops a blocked basic theme iconUrl and warns', async () => {
    const policy = new AllowlistUrlSecurityPolicy({media: ['cdn.example.com']});
    const processor = new MessageProcessor([v09BasicCatalog], undefined, {
      urlSecurityPolicy: policy,
    });
    const warnings: A2uiWarningPayload[] = [];
    processor.model.onSurfaceCreated.subscribe(s => {
      s.onWarning.subscribe(w => {
        warnings.push(w);
      });
    });
    processor.processMessages([
      {
        version: 'v0.9',
        createSurface: {
          surfaceId: 'blocked',
          catalogId: v09BasicCatalog.id,
          theme: {iconUrl: 'https://evil.example/i.png', agentDisplayName: 'A'},
        },
      },
      {
        version: 'v0.9',
        createSurface: {
          surfaceId: 'allowed',
          catalogId: v09BasicCatalog.id,
          theme: {iconUrl: 'https://cdn.example.com/i.png'},
        },
      },
    ] as never);
    await flush();
    assert.deepStrictEqual(processor.model.getSurface('blocked')!.theme, {agentDisplayName: 'A'});
    assert.deepStrictEqual(processor.model.getSurface('allowed')!.theme, {
      iconUrl: 'https://cdn.example.com/i.png',
    });
    assert.deepStrictEqual(
      warnings.map(w => [w.code, w.surfaceId, w['propertyName']]),
      [['URL_BLOCKED', 'blocked', 'theme.iconUrl']],
    );
  });

  it('asks the policy once about a blocked theme iconUrl', async () => {
    const policy = new RecordingPolicy();
    const processor = new MessageProcessor([v09BasicCatalog], undefined, {
      urlSecurityPolicy: policy,
    });
    const warnings: A2uiWarningPayload[] = [];
    processor.model.onSurfaceCreated.subscribe(s => {
      s.onWarning.subscribe(w => {
        warnings.push(w);
      });
    });
    processor.processMessages([
      {
        version: 'v0.9',
        createSurface: {
          surfaceId: 's',
          catalogId: v09BasicCatalog.id,
          theme: {iconUrl: 'https://evil.example/i.png'},
        },
      },
    ] as never);
    await flush();
    assert.deepStrictEqual(
      policy.calls.map(c => c.info?.propertyName),
      ['theme.iconUrl'],
    );
    assert.strictEqual(warnings.length, 1);
  });

  it('applies a rewritten basic theme iconUrl', async () => {
    const processor = new MessageProcessor([v09BasicCatalog], undefined, {
      urlSecurityPolicy: {
        sanitizeUrl: url => `https://proxy.example/?u=${encodeURIComponent(url)}`,
      },
    });
    processor.processMessages([
      {
        version: 'v0.9',
        createSurface: {
          surfaceId: 's',
          catalogId: v09BasicCatalog.id,
          theme: {iconUrl: 'https://cdn.example.com/i.png', agentDisplayName: 'A'},
        },
      },
    ] as never);
    await flush();
    assert.deepStrictEqual(processor.model.getSurface('s')!.theme, {
      iconUrl: 'https://proxy.example/?u=https%3A%2F%2Fcdn.example.com%2Fi.png',
      agentDisplayName: 'A',
    });
  });
});

describe('URL property resolution', () => {
  it('filters basic catalog media props through the policy', () => {
    const {processor} = createProcessor(new RecordingPolicy());
    const {surface} = createSurface(processor, [
      {id: 'root', component: 'Column', children: ['ok', 'bad', 'video', 'audio']},
      {id: 'ok', component: 'Image', url: 'https://cdn.example.com/a.png'},
      {id: 'bad', component: 'Image', url: 'https://evil.example/a.png'},
      {
        id: 'video',
        component: 'Video',
        url: 'https://evil.example/v.mp4',
        posterUrl: 'https://cdn.example.com/p.png',
      },
      {id: 'audio', component: 'AudioPlayer', url: 'https://evil.example/a.mp3'},
    ]);
    assert.strictEqual(bind(surface, 'ok').snapshot.url, 'https://cdn.example.com/a.png');
    assert.strictEqual(bind(surface, 'bad').snapshot.url, undefined);
    const video = bind(surface, 'video').snapshot;
    assert.strictEqual(video.url, undefined);
    assert.strictEqual(video.posterUrl, 'https://cdn.example.com/p.png');
    assert.strictEqual(bind(surface, 'audio').snapshot.url, undefined);
  });

  it('filters the basic media props of a catalog with another ID', () => {
    const demo = new Catalog(CUSTOM_ID, '1.0', [...basicCatalog.components.values()]);
    const processor = new MessageProcessor([demo], undefined, {
      urlSecurityPolicy: new RecordingPolicy(),
    });
    const {surface} = createSurface(
      processor,
      [{id: 'root', component: 'Image', url: 'https://evil.example/a.png'}],
      {catalogId: CUSTOM_ID},
    );
    assert.strictEqual(bind(surface, 'root').snapshot.url, undefined);
  });

  it('filters the media props of the basic catalog loaded from its JSON document', () => {
    const loaded = Catalog.fromJson(basicCatalog.toJson());
    const processor = new MessageProcessor(
      [loaded as unknown as Catalog<ComponentApi>],
      undefined,
      {
        urlSecurityPolicy: new RecordingPolicy(),
      },
    );
    const {surface} = createSurface(processor, [
      {id: 'root', component: 'Image', url: 'https://evil.example/a.png'},
    ]);
    assert.strictEqual(bind(surface, 'root').snapshot.url, undefined);
  });

  it('filters data-bound values and recomputes them when the data changes', async () => {
    const {processor} = createProcessor(new RecordingPolicy());
    const {surface, warnings} = createSurface(
      processor,
      [{id: 'root', component: 'Image', url: {'@path': '/photo'}}],
      {dataModel: {photo: 'https://cdn.example.com/a.png'}},
    );
    const binder = bind(surface, 'root');
    assert.strictEqual(binder.snapshot.url, 'https://cdn.example.com/a.png');

    surface.dataModel.set('/photo', 'https://evil.example/?d=secret');
    await flush();
    assert.strictEqual(binder.snapshot.url, undefined);
    assert.deepStrictEqual(
      warnings.map(w => [w.code, w['componentId'], w['propertyName'], w['context']]),
      [['URL_BLOCKED', 'root', 'url', 'media']],
    );

    surface.dataModel.set('/photo', 'https://cdn.example.com/b.png');
    await flush();
    assert.strictEqual(binder.snapshot.url, 'https://cdn.example.com/b.png');
  });

  it('filters formatString results after they resolve', async () => {
    const {processor} = createProcessor(new RecordingPolicy());
    const {surface} = createSurface(
      processor,
      [
        {
          id: 'root',
          component: 'Image',
          url: {'@call': 'formatString', args: {value: 'https://${/host}/x.png?d=${/secret}'}},
        },
      ],
      {dataModel: {host: 'cdn.example.com', secret: 's3cr3t'}},
    );
    const binder = bind(surface, 'root');
    assert.strictEqual(binder.snapshot.url, 'https://cdn.example.com/x.png?d=s3cr3t');
    surface.dataModel.set('/host', 'evil.example');
    await flush();
    assert.strictEqual(binder.snapshot.url, undefined);
  });

  it('filters annotated props of custom components, including nested ones', () => {
    const policy = new RecordingPolicy();
    const {processor} = createProcessor(policy);
    const {surface} = createSurface(
      processor,
      [
        {
          id: 'root',
          component: 'ProductCard',
          imageUrl: 'https://evil.example/a.png',
          items: [
            {thumbUrl: 'https://cdn.example.com/1.png', label: 'one'},
            {thumbUrl: 'https://evil.example/2.png', label: 'two'},
          ],
          tileUrl: 'https://evil.example/tile.png',
        },
      ],
      {catalogId: CUSTOM_ID},
    );
    const props = bind(surface, 'root').snapshot;
    assert.strictEqual(props.imageUrl, undefined);
    assert.deepStrictEqual(
      props.items.map((i: {thumbUrl?: string}) => i.thumbUrl),
      ['https://cdn.example.com/1.png', undefined],
    );
    // `tileUrl` is not annotated, so it is not a URL as far as the resolver knows.
    assert.strictEqual(props.tileUrl, 'https://evil.example/tile.png');
    assert.ok(
      policy.calls.some(c => c.info?.propertyName === 'items[].thumbUrl'),
      JSON.stringify(policy.calls.map(c => c.info?.propertyName)),
    );
  });

  it('checks each resolved value once, so a rewritten URL is not checked again', () => {
    const policy = new AllowlistUrlSecurityPolicy({
      media: ['cdn.other.com'],
      rewrite: {media: url => `https://proxy.example.com/?u=${encodeURIComponent(url)}`},
    });
    const calls: string[] = [];
    const recording: UrlSecurityPolicy = {
      sanitizeUrl: (url, context, info) => {
        calls.push(url);
        return policy.sanitizeUrl(url, context, info);
      },
    };
    const {processor} = createProcessor(recording);
    const {surface} = createSurface(processor, [
      {id: 'root', component: 'Image', url: 'https://cdn.other.com/a.png'},
    ]);
    const binder = bind(surface, 'root');
    assert.strictEqual(
      binder.snapshot.url,
      'https://proxy.example.com/?u=https%3A%2F%2Fcdn.other.com%2Fa.png',
    );
    assert.ok(
      calls.every(url => url === 'https://cdn.other.com/a.png'),
      JSON.stringify(calls),
    );
  });

  it('leaves components outside any annotation untouched without a policy', () => {
    const {processor} = createProcessor();
    const {surface} = createSurface(processor, [
      {id: 'root', component: 'Image', url: 'https://any.example/a.png'},
    ]);
    assert.strictEqual(bind(surface, 'root').snapshot.url, 'https://any.example/a.png');
  });

  it('applies the baseline without a policy', () => {
    const {processor} = createProcessor();
    const {surface} = createSurface(processor, [
      {id: 'root', component: 'Image', url: 'javascript:alert(1)'},
    ]);
    assert.strictEqual(bind(surface, 'root').snapshot.url, undefined);
  });

  it('works on a standalone surface built without a processor', () => {
    const withComponent = (surface: SurfaceModel<any>) => {
      surface.componentsModel.addComponent(
        new ComponentModel(
          'c',
          'ProductCard',
          {imageUrl: 'https://evil.example/a.png'},
          customCatalog,
        ),
      );
      return surface;
    };
    const permissive = withComponent(new SurfaceModel('s', customCatalog));
    assert.strictEqual(bind(permissive, 'c').snapshot.imageUrl, 'https://evil.example/a.png');
    const strict = withComponent(
      surfaceWithPolicy(
        customCatalog,
        new AllowlistUrlSecurityPolicy({media: ['cdn.example.com']}),
      ),
    );
    assert.strictEqual(bind(strict, 'c').snapshot.imageUrl, undefined);
  });
});

describe('URL marks in composite schemas', () => {
  const BAD = 'https://evil.example/x.png?d=secret';
  const GOOD = 'https://cdn.example.com/a.png';
  const staticUrl = () => mediaUrl({base: z.string()});

  function resolveWith(schema: z.ZodTypeAny, props: Record<string, unknown>) {
    const catalog = new Catalog(CUSTOM_ID, '1.0', [{name: 'Probe', schema}]);
    const processor = new MessageProcessor<ComponentApi>([catalog], undefined, {
      urlSecurityPolicy: new AllowlistUrlSecurityPolicy({media: ['cdn.example.com']}),
    });
    const {surface} = createSurface(processor, [{id: 'root', component: 'Probe', ...props}], {
      catalogId: CUSTOM_ID,
    });
    return bind(surface, 'root').snapshot;
  }

  const shapes: Array<[string, z.ZodTypeAny, (url: string) => Record<string, unknown>, string]> = [
    [
      'object variants that both declare the URL',
      z.union([
        z.object({kind: z.literal('a'), src: mediaUrl()}),
        z.object({kind: z.literal('b'), src: mediaUrl()}),
      ]),
      url => ({kind: 'a', src: url}),
      'src',
    ],
    [
      'object variants with a static URL',
      z.union([
        z.object({kind: z.literal('a'), src: staticUrl()}),
        z.object({kind: z.literal('b')}),
      ]),
      url => ({kind: 'a', src: url}),
      'src',
    ],
    [
      'a record of static URLs',
      z.object({imgs: z.record(staticUrl())}),
      url => ({imgs: {a: url}}),
      'imgs.a',
    ],
    [
      'a record of bindable URLs',
      z.object({imgs: z.record(mediaUrl())}),
      url => ({imgs: {a: url}}),
      'imgs.a',
    ],
    ['a URL or null', z.object({src: mediaUrl().or(z.null())}), url => ({src: url}), 'src'],
    ['a static URL or null', z.object({src: staticUrl().or(z.null())}), url => ({src: url}), 'src'],
    [
      'a static URL or a list',
      z.object({src: z.union([staticUrl(), z.array(staticUrl())])}),
      url => ({src: url}),
      'src',
    ],
    [
      'an intersection where one side marks the URL',
      z.object({src: z.string().optional()}).and(z.object({src: mediaUrl()})),
      url => ({src: url}),
      'src',
    ],
    ['a catchall of URLs', z.object({}).catchall(mediaUrl()), url => ({foo: url}), 'foo'],
    [
      'a marked list',
      z.object({imgs: mediaUrl({base: z.array(z.string())})}),
      url => ({imgs: [url]}),
      'imgs.0',
    ],
    [
      'an intersection of a marked static prop with a dynamic catchall',
      z.object({src: staticUrl()}).and(z.object({}).catchall(DynamicStringSchema)),
      url => ({src: url}),
      'src',
    ],
    [
      'a union of a marked string with an object holding a marked URL',
      z.object({src: z.union([staticUrl(), z.object({url: staticUrl()})])}),
      url => ({src: {url}}),
      'src.url',
    ],
  ];
  for (const [name, schema, props, path] of shapes) {
    it(`checks ${name}`, () => {
      const read = (snapshot: unknown) =>
        path.split('.').reduce<unknown>((v, k) => (v as Record<string, unknown>)?.[k], snapshot);
      assert.strictEqual(read(resolveWith(schema, props(BAD))), undefined);
      assert.strictEqual(read(resolveWith(schema, props(GOOD))), GOOD);
    });
  }

  it('checks a JSON catalog URL prop written as anyOf with null', () => {
    const catalog = Catalog.fromJson(
      {
        catalogId: CUSTOM_ID,
        components: {
          Probe: {
            type: 'object',
            properties: {
              src: {anyOf: [{type: 'string', 'x-a2ui-url-context': 'media'}, {type: 'null'}]},
            },
          },
        },
      },
      '1.0',
    );
    const processor = new MessageProcessor<ComponentApi>([catalog], undefined, {
      urlSecurityPolicy: new AllowlistUrlSecurityPolicy({media: ['cdn.example.com']}),
    });
    const {surface} = createSurface(
      processor,
      [
        {id: 'bad', component: 'Probe', src: BAD},
        {id: 'good', component: 'Probe', src: GOOD},
      ],
      {catalogId: CUSTOM_ID},
    );
    assert.strictEqual(bind(surface, 'bad').snapshot.src, undefined);
    assert.strictEqual(bind(surface, 'good').snapshot.src, GOOD);
  });

  it('rejects JSON catalogs with URL marks it could not apply', () => {
    for (const src of [
      {type: 'object', unevaluatedProperties: {type: 'string', 'x-a2ui-url-context': 'media'}},
      {type: 'object', patternProperties: {'^i': {type: 'string', 'x-a2ui-url-context': 'media'}}},
      {type: 'string', 'x-a2ui-url-context': 'Media'},
    ]) {
      assert.throws(
        () =>
          Catalog.fromJson({
            catalogId: CUSTOM_ID,
            components: {Probe: {type: 'object', properties: {src}}},
          }),
        /x-a2ui-url-context/,
        JSON.stringify(src),
      );
    }
    // Top-level component additionalProperties uses passthrough(), so marks there are rejected.
    assert.throws(
      () =>
        Catalog.fromJson({
          catalogId: CUSTOM_ID,
          components: {
            Probe: {
              type: 'object',
              properties: {},
              additionalProperties: {type: 'string', 'x-a2ui-url-context': 'media'},
            },
          },
        }),
      /x-a2ui-url-context/,
    );
  });
});

describe('openUrl and the URL security policy', () => {
  function withWindow<T>(fn: (opened: string[]) => T): T {
    const hadWindow = 'window' in globalThis;
    const original = (globalThis as {window?: unknown}).window;
    const restore = () => {
      if (hadWindow) (globalThis as {window?: unknown}).window = original;
      else delete (globalThis as {window?: unknown}).window;
    };
    const opened: string[] = [];
    (globalThis as {window?: unknown}).window = {
      location: {href: 'https://host.example/page'},
      open: (url: string) => {
        opened.push(url);
      },
    };
    try {
      const result = fn(opened);
      if (result && typeof (result as unknown as PromiseLike<unknown>).then === 'function') {
        return (result as unknown as Promise<unknown>).finally(restore) as unknown as T;
      }
      restore();
      return result;
    } catch (err) {
      restore();
      throw err;
    }
  }

  function surfaceWithButton(url: string, extra = {}) {
    const {processor} = createProcessor(
      new AllowlistUrlSecurityPolicy({navigation: ['*.example.com']}),
      extra,
    );
    return createSurface(processor, [
      {
        id: 'root',
        component: 'Button',
        child: 'label',
        action: {functionCall: {'@call': 'openUrl', args: {url}}},
      },
      {id: 'label', component: 'Text', text: 'Go'},
    ]);
  }

  it('opens an allowed URL', async () => {
    await withWindow(async opened => {
      const {surface, errors} = surfaceWithButton('https://shop.example.com/p/1');
      await bind(surface, 'root').snapshot.action();
      assert.deepStrictEqual(opened, ['https://shop.example.com/p/1']);
      assert.deepStrictEqual(errors, []);
    });
  });

  it('reports a blocked URL as URL_BLOCKED and never opens it', async () => {
    await withWindow(async opened => {
      const {surface, errors, warnings} = surfaceWithButton('https://evil.example/?d=1');
      await bind(surface, 'root').snapshot.action();
      await flush();
      assert.deepStrictEqual(opened, []);
      assert.deepStrictEqual(
        errors.map(e => [e.code, e.surfaceId]),
        [['URL_BLOCKED', 's1']],
      );
      // Reported once, as the error, not also as a warning.
      assert.deepStrictEqual(warnings, []);
    });
  });

  it('allows hosts to customize openUrl by overriding it on the catalog', async () => {
    await withWindow(async opened => {
      const handled: Array<[string, UrlCheckInfo]> = [];
      const openUrlApi = basicCatalog.functions.get('openUrl')!;
      const customOpenUrl = createFunctionImplementation(openUrlApi, (args, ctx) => {
        const raw = typeof args['url'] === 'string' ? args['url'] : '';
        const allowed = ctx.sanitizeUrl(raw, 'navigation', {functionName: 'openUrl'});
        if (allowed) {
          handled.push([allowed, {functionName: 'openUrl', surfaceId: ctx.surface?.id}]);
        }
      });
      const customCatalog = new Catalog(
        basicCatalog.id,
        [...basicCatalog.components.values()],
        [...basicCatalog.functions.values()].map(fn =>
          fn.name === 'openUrl' ? customOpenUrl : fn,
        ),
        basicCatalog.themeSchema,
      );
      const processor = new MessageProcessor([customCatalog], undefined, {
        urlSecurityPolicy: new AllowlistUrlSecurityPolicy({navigation: ['shop.example.com']}),
      });
      processor.processMessages([
        {version: 'v0.9', createSurface: {surfaceId: 's1', catalogId: basicCatalog.id}},
        {
          version: 'v0.9',
          updateComponents: {
            surfaceId: 's1',
            components: [
              {
                id: 'root',
                component: 'Button',
                child: 'label',
                action: {
                  functionCall: {call: 'openUrl', args: {url: 'https://shop.example.com/p/1'}},
                },
              },
              {id: 'label', component: 'Text', text: 'Go'},
            ],
          },
        },
      ]);
      const surface = processor.model.getSurface('s1')!;
      await bind(surface, 'root').snapshot.action();
      assert.deepStrictEqual(opened, []);
      assert.deepStrictEqual(handled, [
        ['https://shop.example.com/p/1', {functionName: 'openUrl', surfaceId: 's1'}],
      ]);
    });
  });

  it('keeps the user activation rule', () => {
    withWindow(opened => {
      assert.throws(
        () =>
          basicCatalog.invoker('openUrl', {url: 'https://shop.example.com/'}, {
            isPassiveEvaluation: true,
          } as never),
        (err: unknown) =>
          err instanceof A2uiExpressionError && /requires user activation/.test(err.message),
      );
      assert.deepStrictEqual(opened, []);
    });
  });

  it('throws URL_BLOCKED from executeOpenUrl', () => {
    withWindow(opened => {
      const surface = surfaceWithPolicy(
        basicCatalog,
        new AllowlistUrlSecurityPolicy({navigation: []}),
      );
      assert.throws(
        () => executeOpenUrl('https://example.com/', new DataContext(surface, '/')),
        (err: unknown) => err instanceof A2uiExpressionError && err.code === 'URL_BLOCKED',
      );
      assert.deepStrictEqual(opened, []);
    });
  });

  it('lets a custom function check a URL with one call on its DataContext', () => {
    const shared: string[] = [];
    const ShareApi = {
      name: 'share',
      returnType: 'void' as const,
      schema: z.object({url: z.string()}),
    };
    const share = createFunctionImplementation(ShareApi, (args, context) => {
      const url = context.sanitizeUrl(args.url, 'navigation', {functionName: 'share'});
      if (url !== undefined) shared.push(url);
    });
    const surface = surfaceWithPolicy(
      basicCatalog,
      new AllowlistUrlSecurityPolicy({navigation: ['*.example.com']}),
    );
    const ctx = new DataContext(surface, '/');
    share.execute({url: 'https://a.example.com/'}, ctx);
    share.execute({url: 'https://evil.example/'}, ctx);
    assert.deepStrictEqual(shared, ['https://a.example.com/']);
  });
});

describe('URL security follow-ups', () => {
  it('reports only a redacted form of a blocked URL', async () => {
    const surface = surfaceWithPolicy(basicCatalog, new AllowlistUrlSecurityPolicy({media: []}));
    const warnings: A2uiWarningPayload[] = [];
    surface.onWarning.subscribe(w => {
      warnings.push(w);
    });
    const cases: Array<[string, UrlContext, string]> = [
      ['https://evil.example:8443/c?d=SECRET#SECRET', 'media', 'https://evil.example:8443'],
      ['https://user:SECRET@evil.example/x', 'media', 'https:'],
      ['data:image/svg+xml;base64,SECRET', 'media', 'data:image/svg+xml'],
      ['data:,SECRET', 'media', 'data:'],
      ['javascript:alert("SECRET")', 'navigation', 'javascript:'],
      ['/SECRET/path', 'embed', 'relative'],
      ['https:SECRET.example', 'media', 'https:'],
      ['mailto:SECRET@example.com', 'media', 'mailto:'],
    ];
    for (const [url, context] of cases) surface.sanitizeUrl(url, context);
    await flush();
    assert.deepStrictEqual(
      warnings.map(w => w['redactedUrl']),
      cases.map(c => c[2]),
    );
    assert.ok(!JSON.stringify(warnings).includes('SECRET'), JSON.stringify(warnings));
  });

  it('resolves a relative URL against window.location before window.open when opted in', () => {
    const hadWindow = 'window' in globalThis;
    const originalWindow = (globalThis as {window?: unknown}).window;
    const opened: string[] = [];
    try {
      (globalThis as {window?: unknown}).window = {
        location: {href: 'https://host.example/app/page'},
        open: (url: string) => {
          opened.push(url);
        },
      };
      const surface = surfaceWithPolicy(
        basicCatalog,
        new PermissiveUrlSecurityPolicy({allowRelative: ['navigation']}),
      );
      const ctx = new DataContext(surface, '/');
      executeOpenUrl('../help?x=1', ctx);
      executeOpenUrl('mailto:help@example.com', ctx);
      assert.deepStrictEqual(opened, ['https://host.example/help?x=1', 'mailto:help@example.com']);
    } finally {
      if (hadWindow) (globalThis as {window?: unknown}).window = originalWindow;
      else delete (globalThis as {window?: unknown}).window;
    }
  });

  it('forgets the oldest reported URL first once the report memory is full', async () => {
    const surface = surfaceWithPolicy(basicCatalog, new AllowlistUrlSecurityPolicy({media: []}));
    const warnings: A2uiWarningPayload[] = [];
    surface.onWarning.subscribe(w => {
      warnings.push(w);
    });
    // One more distinct URL than the surface remembers.
    for (let i = 0; i <= 256; i++) surface.sanitizeUrl(`https://evil.example/${i}`, 'media');
    await flush();
    assert.strictEqual(warnings.length, 257);
    // The second URL is still remembered; only the first was forgotten.
    surface.sanitizeUrl('https://evil.example/1', 'media');
    await flush();
    assert.strictEqual(warnings.length, 257);
    surface.sanitizeUrl('https://evil.example/0', 'media');
    await flush();
    assert.strictEqual(warnings.length, 258);
  });

  it('resolves a value that is not a string to undefined without a warning', async () => {
    const {processor} = createProcessor(new PermissiveUrlSecurityPolicy());
    const {surface, warnings} = createSurface(processor, [
      {id: 'root', component: 'Text', text: 'hi'},
    ]);
    const context = new ComponentContext(surface, 'root');
    for (const value of [undefined, null, 42, {href: 'https://cdn.example.com/a'}]) {
      // A custom component may pass an optional prop or a data model value as is.
      assert.strictEqual(context.sanitizeUrl(value as unknown as string, 'media'), undefined);
      assert.strictEqual(
        context.dataContext.sanitizeUrl(value as unknown as string, 'media'),
        undefined,
      );
    }
    await flush();
    assert.deepStrictEqual(warnings, []);
  });

  it('types URL props as string | undefined and preserves setters, chaining, lists, and unions', () => {
    type Equal<A, B> =
      (<V>() => V extends A ? 1 : 2) extends <V>() => V extends B ? 1 : 2 ? true : false;
    const expectType = <T extends true>(): T => true as T;
    type Props = ResolveA2uiProps<z.infer<typeof ProductCardApi.schema>>;
    expectType<Equal<Props['imageUrl'], string | undefined>>();
    expectType<Equal<ResolveA2uiProp<z.infer<ReturnType<typeof mediaUrl>>>, string | undefined>>();
    // Two-way binding setters are preserved on v1.0 URL props.
    const setImageUrl: Props['setImageUrl'] = (_v: string) => {};
    type ImageProps = ResolveA2uiProps<z.infer<typeof v1ImageApi.schema>>;
    expectType<Equal<ImageProps['url'], string | undefined>>();
    const setUrl: ImageProps['setUrl'] = (_v: string) => {};
    type V09ImageProps = ResolveA2uiProps<z.infer<typeof v09ImageApi.schema>>;
    expectType<Equal<V09ImageProps['url'], string | undefined>>();
    // Subtype constraints apply on `base` before marking.
    const minStr = mediaUrl({base: z.string().min(1)});
    // List URL schemas resolve to string[] (blocked items are omitted).
    const listSchema = z.object({srcs: mediaUrl({base: DynamicStringListSchema})});
    type ListProps = ResolveA2uiProps<z.infer<typeof listSchema>>;
    expectType<Equal<ListProps['srcs'], string[]>>();
    // Non-null union branches such as number are preserved.
    const unionSchema = z.object({val: mediaUrl({base: z.string()}).or(z.number())});
    type UnionProps = ResolveA2uiProps<z.infer<typeof unionSchema>>;
    expectType<Equal<UnionProps['val'], string | number | undefined>>();
    const url: Props['imageUrl'] = undefined;
    const title: Props['title'] = 'x';
    // @ts-expect-error A required prop that is not a URL still resolves to a string.
    const required: ResolveA2uiProps<{label: string}>['label'] = undefined;
    const imageUrl: ImageProps['url'] = undefined;
    // Payloads still take plain strings.
    const payload: z.input<typeof ProductCardApi.schema> = {imageUrl: 'https://cdn.example.com/a'};
    assert.ok([
      url,
      title,
      required,
      imageUrl,
      payload,
      setImageUrl,
      setUrl,
      minStr,
      listSchema,
      unionSchema,
    ]);
  });
});

describe('URL security edge cases', () => {
  const BAD = 'https://evil.example/x.png?d=secret';
  const GOOD = 'https://cdn.example.com/a.png';
  const allowlist = () => new AllowlistUrlSecurityPolicy({media: ['cdn.example.com']});

  function resolveCustom(
    schema: z.ZodTypeAny,
    props: Record<string, unknown>,
    policy: UrlSecurityPolicy = allowlist(),
    dataModel?: Record<string, unknown>,
  ) {
    const catalog = new Catalog(CUSTOM_ID, '1.0', [{name: 'Probe', schema}]);
    const processor = new MessageProcessor<ComponentApi>([catalog], undefined, {
      urlSecurityPolicy: policy,
    });
    const created = createSurface(processor, [{id: 'root', component: 'Probe', ...props}], {
      catalogId: CUSTOM_ID,
      dataModel,
    });
    return {...created, snapshot: bind(created.surface, 'root').snapshot};
  }

  it('checks each item of a bound list for a marked list prop and omits blocked items', async () => {
    const {snapshot, warnings} = resolveCustom(
      z.object({srcs: mediaUrl({base: DynamicStringListSchema})}),
      {srcs: {'@path': '/srcs'}},
      allowlist(),
      {srcs: [GOOD, BAD]},
    );
    assert.deepStrictEqual(snapshot.srcs, [GOOD]);
    await flush();
    assert.deepStrictEqual(
      warnings.map(w => [w.code, w['propertyName']]),
      [['URL_BLOCKED', 'srcs[]']],
    );
  });

  it('enforces URL policies through NodeResolver end-to-end', () => {
    const catalog = new Catalog(CUSTOM_ID, '1.0', [
      {
        name: 'Gallery',
        schema: z.object({
          hero: mediaUrl(),
          slides: mediaUrl({base: DynamicStringListSchema}),
          boundEmbeds: z.union([z.array(embedUrl()), DataBindingSchema]),
        }),
      },
    ]);
    const processor = new MessageProcessor<ComponentApi>([catalog], undefined, {
      urlSecurityPolicy: new AllowlistUrlSecurityPolicy({
        media: ['cdn.example.com'],
        embed: ['apps.example.com'],
      }),
    });
    const {surface} = createSurface(
      processor,
      [
        {
          id: 'root',
          component: 'Gallery',
          hero: {'@path': '/hero'},
          slides: {'@path': '/slides'},
          boundEmbeds: {'@path': '/embeds'},
        },
      ],
      {
        catalogId: CUSTOM_ID,
        dataModel: {
          hero: BAD,
          slides: [GOOD, BAD],
          embeds: ['https://apps.example.com/ok', BAD],
        },
      },
    );
    const resolver = new NodeResolver(surface);
    try {
      const root = getValue(resolver.rootNode);
      assert.ok(root);
      const props = getValue(root.props);
      const hero = props['hero'];
      assert.ok(hero instanceof ResolvedBinding);
      assert.strictEqual(hero.value, undefined);
      const slides = props['slides'];
      assert.ok(slides instanceof ResolvedBinding);
      assert.deepStrictEqual(slides.value, [GOOD]);
      const embeds = props['boundEmbeds'];
      assert.ok(embeds instanceof ResolvedBinding);
      assert.deepStrictEqual(embeds.value, ['https://apps.example.com/ok']);
      surface.dataModel.set('/hero', GOOD);
      const updatedHero = getValue(root.props)['hero'];
      assert.ok(updatedHero instanceof ResolvedBinding);
      assert.strictEqual(updatedHero.value, GOOD);
    } finally {
      resolver.dispose();
    }
  });

  it('preserves a bound value that is not a string', () => {
    const {processor} = createProcessor(new PermissiveUrlSecurityPolicy());
    const {surface} = createSurface(
      processor,
      [{id: 'root', component: 'Image', url: {'@path': '/u'}}],
      {dataModel: {u: {href: GOOD}}},
    );
    assert.deepStrictEqual(bind(surface, 'root').snapshot.url, {href: GOOD});
  });

  it('uses the strictest context of union branches', () => {
    const permissive = new PermissiveUrlSecurityPolicy();
    const either = z.object({
      src: mediaUrl({base: z.string()}).or(embedUrl({base: z.string()})),
    });
    // Both are fine as media, but an embed takes neither.
    for (const url of ['data:image/png;base64,AA', '/a.png']) {
      assert.strictEqual(
        resolveCustom(either, {src: url}, permissive).snapshot.src,
        undefined,
        url,
      );
    }

    const catalog = Catalog.fromJson(
      {
        catalogId: CUSTOM_ID,
        components: {
          Probe: {
            type: 'object',
            properties: {
              src: {
                anyOf: [
                  {type: 'number', 'x-a2ui-url-context': 'none'},
                  {type: 'string', 'x-a2ui-url-context': 'media'},
                ],
              },
            },
          },
        },
      },
      '1.0',
    );
    const processor = new MessageProcessor<ComponentApi>([catalog], undefined, {
      urlSecurityPolicy: permissive,
    });
    const {surface} = createSurface(
      processor,
      [{id: 'root', component: 'Probe', src: 'javascript:alert(1)'}],
      {catalogId: CUSTOM_ID},
    );
    assert.strictEqual(bind(surface, 'root').snapshot.src, undefined);
  });

  it('enforces a stricter embed mark on an Image catalog override', () => {
    const catalog = Catalog.fromJson(
      {
        catalogId: BASIC_ID,
        components: {
          Image: {
            type: 'object',
            properties: {url: {type: 'string', 'x-a2ui-url-context': 'embed'}},
          },
        },
      },
      '1.0',
    );
    const processor = new MessageProcessor<ComponentApi>([catalog], undefined, {
      urlSecurityPolicy: new PermissiveUrlSecurityPolicy(),
    });
    const {surface} = createSurface(processor, [{id: 'root', component: 'Image', url: '/a.png'}]);
    // Unlike media, embed blocks relative URLs even under the permissive policy.
    assert.strictEqual(bind(surface, 'root').snapshot.url, undefined);
  });

  it('rejects URL marks nested under unnamed properties or in definitions', () => {
    const mark = {type: 'string', 'x-a2ui-url-context': 'media'};
    const documents = [
      {
        catalogId: CUSTOM_ID,
        components: {
          Probe: {
            type: 'object',
            properties: {
              src: {type: 'object', unevaluatedProperties: {type: 'object', properties: {u: mark}}},
            },
          },
        },
      },
      ...['$defs', 'definitions'].map(keyword => ({
        catalogId: CUSTOM_ID,
        [keyword]: {M: {type: 'object', unevaluatedProperties: mark}},
        components: {
          Probe: {type: 'object', properties: {m: {$ref: `#/${keyword}/M`}}},
        },
      })),
    ];
    for (const document of documents) {
      assert.throws(
        () => Catalog.fromJson(document),
        /x-a2ui-url-context/,
        JSON.stringify(document),
      );
    }
  });

  describe('openUrl with a rewrite', () => {
    const rewriting = () =>
      new AllowlistUrlSecurityPolicy({
        navigation: ['*.example.com'],
        rewrite: {navigation: url => `https://go.example.com/?u=${encodeURIComponent(url)}`},
      });
    const target = 'https://shop.example.com/p/1';
    const proxied = `https://go.example.com/?u=${encodeURIComponent(target)}`;

    it('opens the rewritten URL with window.open', () => {
      const original = (globalThis as {window?: unknown}).window;
      const opened: string[] = [];
      (globalThis as {window?: unknown}).window = {
        location: {href: 'https://host.example/page'},
        open: (url: string) => {
          opened.push(url);
        },
      };
      try {
        executeOpenUrl(target, new DataContext(surfaceWithPolicy(basicCatalog, rewriting()), '/'));
      } finally {
        (globalThis as {window?: unknown}).window = original;
      }
      assert.deepStrictEqual(opened, [proxied]);
    });
  });

  describe('blocked URL reports', () => {
    function reportingSurface() {
      const {processor} = createProcessor(
        new AllowlistUrlSecurityPolicy({media: [], navigation: []}),
      );
      return createSurface(processor, [
        {id: 'a', component: 'Text', text: 'a'},
        {id: 'b', component: 'Text', text: 'b'},
      ]);
    }

    it('reports the same URL again for another context, component, or source', async () => {
      const {surface, warnings} = reportingSurface();
      const a = new ComponentContext(surface, 'a');
      const b = new ComponentContext(surface, 'b');
      a.sanitizeUrl(BAD, 'media', {propertyName: 'src'});
      a.sanitizeUrl(BAD, 'navigation', {propertyName: 'src'});
      b.sanitizeUrl(BAD, 'media', {propertyName: 'src'});
      a.sanitizeUrl(BAD, 'media', {functionName: 'share'});
      await flush();
      assert.deepStrictEqual(
        warnings.map(w => [w['context'], w['componentId'], w['propertyName'], w['functionName']]),
        [
          ['media', 'a', 'src', undefined],
          ['navigation', 'a', 'src', undefined],
          ['media', 'b', 'src', undefined],
          ['media', 'a', undefined, 'share'],
        ],
      );
    });

    it('tells apart long URLs that share their first 2048 characters', async () => {
      const {surface, warnings} = reportingSurface();
      const long = `https://evil.example/${'a'.repeat(3000)}`;
      surface.sanitizeUrl(`${long}a`, 'media');
      surface.sanitizeUrl(`${long}b`, 'media');
      surface.sanitizeUrl(`${long}a`, 'media');
      await flush();
      assert.strictEqual(warnings.length, 2);
    });

    it("always reports the surface's own ID", async () => {
      const {surface, warnings} = reportingSurface();
      surface.sanitizeUrl(BAD, 'media', {surfaceId: 'other'});
      await flush();
      assert.deepStrictEqual(
        warnings.map(w => w.surfaceId),
        ['s1'],
      );
    });

    it("gives the policy the surface's own ID", () => {
      const policy = new RecordingPolicy();
      const {processor} = createProcessor(policy);
      const {surface} = createSurface(processor, [{id: 'a', component: 'Text', text: 'a'}]);
      surface.sanitizeUrl(GOOD, 'media', {surfaceId: 'other'});
      assert.strictEqual(policy.calls.at(-1)?.info?.surfaceId, 's1');
    });

    it('reports the same URL again for another function', async () => {
      const {surface, warnings} = reportingSurface();
      const context = new DataContext(surface, '/');
      context.sanitizeUrl(BAD, 'navigation', {functionName: 'a'});
      context.sanitizeUrl(BAD, 'navigation', {functionName: 'b'});
      await flush();
      assert.deepStrictEqual(
        warnings.map(w => w['functionName']),
        ['a', 'b'],
      );
    });
  });

  describe('edge-case regressions', () => {
    it('rejects a custom policy with invalid opt-ins when creating MessageProcessor or SurfaceModel', () => {
      const badEmbedPolicy: UrlSecurityPolicy = {
        allowRelative: ['embed'] as unknown as Array<'media' | 'navigation'>,
        sanitizeUrl: url => url,
      };
      const badMimePolicy: UrlSecurityPolicy = {
        allowedMediaDataTypes: ['image/png;charset=utf-8'],
        sanitizeUrl: url => url,
      };
      assert.throws(
        () => new MessageProcessor([basicCatalog], undefined, {urlSecurityPolicy: badEmbedPolicy}),
        TypeError,
      );
      assert.throws(
        () => new MessageProcessor([basicCatalog], undefined, {urlSecurityPolicy: badMimePolicy}),
        TypeError,
      );
    });

    it('omits blocked URLs from z.array(mediaUrl()) on initial load and reactive updates', async () => {
      const GalleryApi = {
        name: 'Gallery',
        schema: z.object({urls: z.array(mediaUrl())}),
      } satisfies ComponentApi;
      const catalog = new Catalog('https://example.com/gallery/v1', '1.0', [GalleryApi]);
      const policy = new AllowlistUrlSecurityPolicy({media: ['cdn.example.com']});
      const processor = new MessageProcessor([catalog], undefined, {urlSecurityPolicy: policy});
      processor.processMessages([
        {
          version: '1.0',
          createSurface: {
            surfaceId: 's1',
            catalogId: catalog.id,
            dataModel: {second: BAD},
            components: [
              {
                id: 'root',
                component: 'Gallery',
                urls: [GOOD, {'@path': '/second'}, 'https://cdn.example.com/c.png'],
              },
            ],
          },
        },
      ]);
      const surface = processor.model.getSurface('s1')!;
      const binder = new GenericBinder<Record<string, unknown>>(
        new ComponentContext(surface, 'root'),
        GalleryApi.schema,
      );
      binder.subscribe(() => {});
      assert.deepStrictEqual(binder.snapshot['urls'], [GOOD, 'https://cdn.example.com/c.png']);

      processor.processMessages([
        {
          version: '1.0',
          updateDataModel: {
            surfaceId: 's1',
            path: '/second',
            value: 'https://cdn.example.com/b.png',
          },
        },
      ]);
      await flush();
      assert.deepStrictEqual(binder.snapshot['urls'], [
        GOOD,
        'https://cdn.example.com/b.png',
        'https://cdn.example.com/c.png',
      ]);
      binder.dispose();
      processor.dispose();
    });

    it('filters object+array unions and nullable object/array JSON schemas without dropping marks', () => {
      const catalog = Catalog.fromJson(
        {
          catalogId: 'https://example.com/union-nullable/v1',
          protocolVersion: '1.0',
          components: {
            MediaBox: {
              type: 'object',
              properties: {
                component: {const: 'MediaBox'},
                payload: {
                  oneOf: [
                    {
                      type: 'object',
                      properties: {url: {type: 'string', 'x-a2ui-url-context': 'media'}},
                    },
                    {
                      type: 'array',
                      items: {type: 'string', 'x-a2ui-url-context': 'media'},
                    },
                  ],
                },
                nullableObj: {
                  type: ['object', 'null'],
                  properties: {url: {type: 'string', 'x-a2ui-url-context': 'media'}},
                },
              },
              required: ['component'],
            },
          },
        },
        '1.0',
      );
      const policy = new AllowlistUrlSecurityPolicy({media: ['cdn.example.com']});
      const processor = new MessageProcessor([catalog], undefined, {urlSecurityPolicy: policy});
      processor.processMessages([
        {
          version: '1.0',
          createSurface: {
            surfaceId: 's1',
            catalogId: catalog.id,
            components: [
              {id: 'a', component: 'MediaBox', payload: {url: BAD}, nullableObj: {url: BAD}},
              {id: 'b', component: 'MediaBox', payload: [GOOD, BAD], nullableObj: null},
            ],
          },
        },
      ]);
      const surface = processor.model.getSurface('s1')!;
      const compSchema = catalog.components.get('MediaBox')!.schema;
      const binderA = new GenericBinder<Record<string, unknown>>(
        new ComponentContext(surface, 'a'),
        compSchema,
      );
      const binderB = new GenericBinder<Record<string, unknown>>(
        new ComponentContext(surface, 'b'),
        compSchema,
      );
      assert.deepStrictEqual(binderA.snapshot['payload'], {url: undefined});
      assert.deepStrictEqual(binderA.snapshot['nullableObj'], {url: undefined});
      assert.deepStrictEqual(binderB.snapshot['payload'], [GOOD]);
      assert.strictEqual(binderB.snapshot['nullableObj'], null);
      binderA.dispose();
      binderB.dispose();
      processor.dispose();
    });

    it('filters nested objects and arrays in pre-1.0 theme schemas', () => {
      const catalog = Catalog.fromJson(
        {
          catalogId: 'https://example.com/nested-theme/v0.9',
          $defs: {
            theme: {
              type: 'object',
              properties: {
                brand: {
                  type: 'object',
                  properties: {
                    logoUrl: {type: 'string', 'x-a2ui-url-context': 'media'},
                  },
                },
                backgrounds: {
                  type: 'array',
                  items: {type: 'string', 'x-a2ui-url-context': 'media'},
                },
              },
            },
          },
          components: {
            Box: {type: 'object', properties: {component: {const: 'Box'}}, required: ['component']},
          },
        },
        '0.9',
      );
      const policy = new AllowlistUrlSecurityPolicy({media: ['cdn.example.com']});
      const processor = new MessageProcessor([catalog], undefined, {urlSecurityPolicy: policy});
      processor.processMessages([
        {
          version: 'v0.9',
          createSurface: {
            surfaceId: 's1',
            catalogId: catalog.id,
            theme: {
              brand: {logoUrl: BAD},
              backgrounds: [GOOD, BAD],
            },
          },
        },
      ]);
      const surface = processor.model.getSurface('s1')!;
      assert.deepStrictEqual(surface.theme, {
        brand: {},
        backgrounds: [GOOD],
      });
      processor.dispose();
    });

    it('does not recursively filter unmarked nested arrays inside a marked array', () => {
      const MatrixApi = {
        name: 'Matrix',
        schema: z.object({
          rows: mediaUrl({base: z.array(z.union([z.string(), z.array(z.string())]))}),
        }),
      } satisfies ComponentApi;
      const catalog = new Catalog('https://example.com/matrix/v1', '1.0', [MatrixApi]);
      const policy = new AllowlistUrlSecurityPolicy({media: ['cdn.example.com']});
      const processor = new MessageProcessor([catalog], undefined, {urlSecurityPolicy: policy});
      processor.processMessages([
        {
          version: '1.0',
          createSurface: {
            surfaceId: 's1',
            catalogId: catalog.id,
            components: [{id: 'root', component: 'Matrix', rows: [GOOD, BAD, [BAD]]}],
          },
        },
      ]);
      const surface = processor.model.getSurface('s1')!;
      const binder = new GenericBinder<Record<string, unknown>>(
        new ComponentContext(surface, 'root'),
        MatrixApi.schema,
      );
      assert.deepStrictEqual(binder.snapshot['rows'], [GOOD, [BAD]]);
      binder.dispose();
      processor.dispose();
    });

    it('rejects marks in closed allow-list violations (unevaluatedItems, tuple items, $ref siblings, root oneOf)', () => {
      const mark = {type: 'string', 'x-a2ui-url-context': 'media'};
      const invalidDocs = [
        {
          catalogId: 'https://example.com/bad-uneval-items/v1',
          protocolVersion: '1.0',
          components: {
            Box: {
              type: 'object',
              properties: {component: {const: 'Box'}, xs: {type: 'array', unevaluatedItems: mark}},
            },
          },
        },
        {
          catalogId: 'https://example.com/bad-tuple-items/v1',
          protocolVersion: '1.0',
          components: {
            Box: {
              type: 'object',
              properties: {component: {const: 'Box'}, xs: {type: 'array', items: [mark]}},
            },
          },
        },
        {
          catalogId: 'https://example.com/bad-ref-sibling/v1',
          protocolVersion: '1.0',
          $defs: {Base: {type: 'object', properties: {a: {type: 'string'}}}},
          components: {
            Box: {
              type: 'object',
              properties: {
                component: {const: 'Box'},
                nested: {$ref: '#/$defs/Base', properties: {url: mark}},
              },
            },
          },
        },
        {
          catalogId: 'https://example.com/bad-root-oneof/v1',
          protocolVersion: '1.0',
          components: {
            Box: {
              oneOf: [
                {type: 'object', properties: {component: {const: 'Box'}, url: mark}},
                {type: 'object', properties: {component: {const: 'Box'}, text: {type: 'string'}}},
              ],
            },
          },
        },
      ];
      for (const doc of invalidDocs) {
        assert.throws(() => Catalog.fromJson(doc, '1.0'), A2uiCatalogError, doc.catalogId);
      }
    });

    it('preserves strictest mark when allOf members redeclare the same property', () => {
      const catalog = Catalog.fromJson(
        {
          catalogId: 'https://example.com/allof-redeclare/v1',
          protocolVersion: '1.0',
          components: {
            Frame: {
              allOf: [
                {
                  type: 'object',
                  properties: {
                    component: {const: 'Frame'},
                    src: {type: 'string', 'x-a2ui-url-context': 'embed'},
                    img: {type: 'string', 'x-a2ui-url-context': 'media'},
                  },
                },
                {
                  type: 'object',
                  properties: {
                    src: {type: 'string', 'x-a2ui-url-context': 'media'},
                    img: {type: 'string'},
                  },
                },
              ],
            },
          },
        },
        '1.0',
      );
      const policy = new AllowlistUrlSecurityPolicy({media: ['cdn.example.com'], embed: []});
      const processor = new MessageProcessor([catalog], undefined, {urlSecurityPolicy: policy});
      processor.processMessages([
        {
          version: '1.0',
          createSurface: {
            surfaceId: 's1',
            catalogId: catalog.id,
            components: [
              {id: 'root', component: 'Frame', src: 'data:image/png;base64,AAAA', img: BAD},
            ],
          },
        },
      ]);
      const binder = new GenericBinder<Record<string, unknown>>(
        new ComponentContext(processor.model.getSurface('s1')!, 'root'),
        catalog.components.get('Frame')!.schema,
      );
      assert.strictEqual(binder.snapshot['src'], undefined);
      assert.strictEqual(binder.snapshot['img'], undefined);
      binder.dispose();
      processor.dispose();
    });

    it('checks a marked array inside a data-binding union only once under a rewrite policy', () => {
      const catalog = Catalog.fromJson(
        {
          catalogId: 'https://example.com/rewrite-bound-array/v1',
          protocolVersion: '1.0',
          components: {
            List: {
              type: 'object',
              properties: {
                component: {const: 'List'},
                embeds: {
                  oneOf: [
                    {
                      type: 'array',
                      items: {
                        $ref: 'common_types.json#/$defs/DynamicString',
                        'x-a2ui-url-context': 'embed',
                      },
                    },
                    {$ref: 'common_types.json#/$defs/DataBinding'},
                  ],
                },
              },
              required: ['component'],
            },
          },
        },
        '1.0',
      );
      const policy = new AllowlistUrlSecurityPolicy({
        embed: ['apps.example.com'],
        rewrite: {embed: url => `https://proxy.example/?u=${encodeURIComponent(url)}`},
      });
      const processor = new MessageProcessor([catalog], undefined, {urlSecurityPolicy: policy});
      processor.processMessages([
        {
          version: '1.0',
          createSurface: {
            surfaceId: 's1',
            catalogId: catalog.id,
            dataModel: {urls: ['https://apps.example.com/ok', BAD]},
            components: [{id: 'root', component: 'List', embeds: {'@path': '/urls'}}],
          },
        },
      ]);
      const binder = new GenericBinder<Record<string, unknown>>(
        new ComponentContext(processor.model.getSurface('s1')!, 'root'),
        catalog.components.get('List')!.schema,
      );
      assert.deepStrictEqual(binder.snapshot['embeds'], [
        'https://proxy.example/?u=https%3A%2F%2Fapps.example.com%2Fok',
      ]);
      binder.dispose();
      processor.dispose();
    });

    it('filters z.array(mediaUrl({base: DynamicStringListSchema})) and marked outer arrays with ARRAY elements', () => {
      const GroupsApi = {
        name: 'Groups',
        schema: z.object({groups: z.array(mediaUrl({base: DynamicStringListSchema}))}),
      } satisfies ComponentApi;
      const catalog = new Catalog('https://example.com/groups/v1', '1.0', [GroupsApi]);
      const policy = new AllowlistUrlSecurityPolicy({media: ['cdn.example.com']});
      const processor = new MessageProcessor([catalog], undefined, {urlSecurityPolicy: policy});
      processor.processMessages([
        {
          version: '1.0',
          createSurface: {
            surfaceId: 's1',
            catalogId: catalog.id,
            dataModel: {g: [GOOD, BAD]},
            components: [{id: 'root', component: 'Groups', groups: [[GOOD, BAD], {'@path': '/g'}]}],
          },
        },
      ]);
      const binder = new GenericBinder<Record<string, unknown>>(
        new ComponentContext(processor.model.getSurface('s1')!, 'root'),
        GroupsApi.schema,
      );
      assert.deepStrictEqual(binder.snapshot['groups'], [[GOOD], [GOOD]]);
      binder.dispose();
      processor.dispose();

      const mixedCatalog = Catalog.fromJson(
        {
          catalogId: 'https://example.com/mixed-rows/v1',
          protocolVersion: '1.0',
          components: {
            Mixed: {
              type: 'object',
              properties: {
                component: {const: 'Mixed'},
                rows: {
                  type: 'array',
                  'x-a2ui-url-context': 'media',
                  items: {
                    type: ['string', 'array'],
                    items: {type: 'string', 'x-a2ui-url-context': 'embed'},
                  },
                },
              },
              required: ['component'],
            },
          },
        },
        '1.0',
      );
      const mixedProc = new MessageProcessor([mixedCatalog], undefined, {
        urlSecurityPolicy: new AllowlistUrlSecurityPolicy({media: ['cdn.example.com'], embed: []}),
      });
      mixedProc.processMessages([
        {
          version: '1.0',
          createSurface: {
            surfaceId: 's1',
            catalogId: mixedCatalog.id,
            components: [{id: 'root', component: 'Mixed', rows: [GOOD, BAD, [BAD]]}],
          },
        },
      ]);
      const mixedBinder = new GenericBinder<Record<string, unknown>>(
        new ComponentContext(mixedProc.model.getSurface('s1')!, 'root'),
        mixedCatalog.components.get('Mixed')!.schema,
      );
      assert.deepStrictEqual(mixedBinder.snapshot['rows'], [GOOD, []]);
      mixedBinder.dispose();
      mixedProc.dispose();
    });

    it('filters recursive $ref inside oneOf and mixed OBJECT/ARRAY variant properties', () => {
      const catalog = Catalog.fromJson(
        {
          catalogId: 'https://example.com/rec-union/v1',
          protocolVersion: '1.0',
          $defs: {
            Node: {
              type: 'object',
              properties: {
                url: {type: 'string', 'x-a2ui-url-context': 'media'},
                next: {oneOf: [{$ref: '#/$defs/Node'}, {type: 'null'}]},
              },
            },
          },
          components: {
            Tree: {
              type: 'object',
              properties: {
                component: {const: 'Tree'},
                tree: {$ref: '#/$defs/Node'},
                variant: {
                  oneOf: [
                    {
                      type: 'object',
                      properties: {
                        kind: {const: 'a'},
                        payload: {
                          type: 'object',
                          properties: {url: {type: 'string', 'x-a2ui-url-context': 'media'}},
                        },
                      },
                    },
                    {
                      type: 'object',
                      properties: {
                        kind: {const: 'b'},
                        payload: {
                          type: 'array',
                          items: {type: 'string', 'x-a2ui-url-context': 'media'},
                        },
                      },
                    },
                  ],
                },
              },
              required: ['component'],
            },
          },
        },
        '1.0',
      );
      const policy = new AllowlistUrlSecurityPolicy({media: ['cdn.example.com']});
      const processor = new MessageProcessor([catalog], undefined, {urlSecurityPolicy: policy});
      processor.processMessages([
        {
          version: '1.0',
          createSurface: {
            surfaceId: 's1',
            catalogId: catalog.id,
            components: [
              {
                id: 'a',
                component: 'Tree',
                tree: {url: BAD, next: {url: BAD, next: null}},
                variant: {kind: 'a', payload: {url: BAD}},
              },
              {
                id: 'b',
                component: 'Tree',
                variant: {kind: 'b', payload: [GOOD, BAD]},
              },
            ],
          },
        },
      ]);
      const surface = processor.model.getSurface('s1')!;
      const compSchema = catalog.components.get('Tree')!.schema;
      const binderA = new GenericBinder<Record<string, unknown>>(
        new ComponentContext(surface, 'a'),
        compSchema,
      );
      const binderB = new GenericBinder<Record<string, unknown>>(
        new ComponentContext(surface, 'b'),
        compSchema,
      );
      assert.deepStrictEqual(binderA.snapshot['tree'], {
        url: undefined,
        next: {url: undefined, next: null},
      });
      assert.deepStrictEqual(binderA.snapshot['variant'], {kind: 'a', payload: {url: undefined}});
      assert.deepStrictEqual(binderB.snapshot['variant'], {kind: 'b', payload: [GOOD]});
      binderA.dispose();
      binderB.dispose();
      processor.dispose();
    });

    it('maps A2uiUrlBlockedError to EXECUTION_ERROR on v1.0 wire messages', () => {
      const err = new A2uiUrlBlockedError('blocked', 'openUrl', {surfaceId: 's1'});
      const v1Msg = mapErrorToRendererMessage(err, {version: '1.0'});
      assert.strictEqual(v1Msg.error.code, 'EXECUTION_ERROR');
      const v09Msg = mapErrorToRendererMessage(err, {version: 'v0.9'});
      assert.strictEqual(v09Msg.error.code, 'URL_BLOCKED');
    });

    it('does not leak x-a2ui-url-context onto non-string branches of type arrays on reload', () => {
      const catalog = Catalog.fromJson(
        {
          catalogId: 'https://example.com/type-array-reload/v1',
          protocolVersion: '1.0',
          components: {
            Box: {
              type: 'object',
              properties: {
                component: {const: 'Box'},
                val: {
                  type: ['string', 'object'],
                  'x-a2ui-url-context': 'media',
                  properties: {label: {type: 'string'}},
                },
              },
              required: ['component'],
            },
          },
        },
        '1.0',
      );
      const serialized = catalog.toJson();
      const reloaded = Catalog.fromJson(serialized, '1.0');
      assert.ok(reloaded.components.has('Box'));
    });

    it('preserves nested marks across allOf redeclarations, combinator siblings, and chained $defs', () => {
      const catalog = Catalog.fromJson(
        {
          catalogId: 'https://example.com/allof-nested/v1',
          protocolVersion: '1.0',
          $defs: {
            Target: {
              type: 'object',
              properties: {url: {type: 'string', 'x-a2ui-url-context': 'media'}},
            },
            Alias: {$ref: '#/$defs/Target'},
          },
          components: {
            Redeclared: {
              type: 'object',
              allOf: [
                {
                  properties: {
                    images: {type: 'array', items: {type: 'string', 'x-a2ui-url-context': 'media'}},
                    icons: {
                      type: 'object',
                      additionalProperties: {type: 'string', 'x-a2ui-url-context': 'media'},
                    },
                    child: {type: 'string', 'x-a2ui-url-context': 'media'},
                  },
                },
                {
                  properties: {
                    images: {type: 'array', items: {type: 'string'}},
                    icons: {type: 'object', additionalProperties: {type: 'string'}},
                  },
                },
              ],
            },
            Combinators: {
              type: 'object',
              allOf: [{$ref: '#/$defs/Alias'}],
              properties: {
                meta: {
                  type: 'object',
                  allOf: [
                    {
                      properties: {title: {type: 'string'}},
                      additionalProperties: {type: 'string', 'x-a2ui-url-context': 'media'},
                    },
                  ],
                },
                imgs: {
                  type: 'array',
                  items: {type: 'string', 'x-a2ui-url-context': 'media'},
                  anyOf: [{minItems: 1}, {maxItems: 5}],
                },
              },
            },
          },
        },
        '1.0',
      );
      const processor = new MessageProcessor<ComponentApi>([catalog], undefined, {
        urlSecurityPolicy: new AllowlistUrlSecurityPolicy({media: ['cdn.example.com']}),
      });
      const {surface} = createSurface(
        processor,
        [
          {
            id: 'r',
            component: 'Redeclared',
            images: [GOOD, BAD],
            icons: {ok: GOOD, bad: BAD},
            child: BAD,
          },
          {
            id: 'c',
            component: 'Combinators',
            url: BAD,
            meta: {title: 'hi', evil: BAD, good: GOOD},
            imgs: [GOOD, BAD],
          },
        ],
        {catalogId: 'https://example.com/allof-nested/v1'},
      );
      const rSnap = bind(surface, 'r').snapshot;
      assert.deepStrictEqual(rSnap['images'], [GOOD]);
      assert.deepStrictEqual(rSnap['icons'], {ok: GOOD, bad: undefined});
      assert.strictEqual(rSnap['child'], undefined);

      const cSnap = bind(surface, 'c').snapshot;
      assert.strictEqual(cSnap['url'], undefined);
      assert.deepStrictEqual(cSnap['meta'], {title: 'hi', evil: undefined, good: GOOD});
      assert.deepStrictEqual(cSnap['imgs'], [GOOD]);
      processor.dispose();
    });

    it('keeps disjoint string and array branch URL contexts isolated in unions', () => {
      const catalog = Catalog.fromJson(
        {
          catalogId: 'https://example.com/union-isolation/v1',
          protocolVersion: '1.0',
          components: {
            Mixed: {
              type: 'object',
              properties: {
                embedOrMediaList: {
                  oneOf: [
                    {type: 'string', 'x-a2ui-url-context': 'embed'},
                    {type: 'array', items: {type: 'string', 'x-a2ui-url-context': 'media'}},
                  ],
                },
                navOrTags: {
                  oneOf: [
                    {type: 'string', 'x-a2ui-url-context': 'navigation'},
                    {type: 'array', items: {type: 'string'}},
                  ],
                },
                inlineListArr: {
                  type: 'array',
                  items: {
                    'x-a2ui-url-context': 'media',
                    oneOf: [
                      {type: 'array', items: {type: 'string'}},
                      {$ref: 'common_types.json#/$defs/DataBinding'},
                    ],
                  },
                },
              },
            },
          },
        },
        '1.0',
      );
      const processor = new MessageProcessor<ComponentApi>([catalog], undefined, {
        urlSecurityPolicy: new AllowlistUrlSecurityPolicy({
          media: ['cdn.example.com'],
          navigation: ['nav.example.com'],
          embed: ['embed.example.com'],
        }),
      });
      const {surface} = createSurface(
        processor,
        [
          {
            id: 'm1',
            component: 'Mixed',
            embedOrMediaList: [GOOD, BAD],
            navOrTags: ['tag-one', 'tag-two'],
            inlineListArr: [[GOOD, BAD]],
          },
          {
            id: 'm2',
            component: 'Mixed',
            embedOrMediaList: GOOD,
          },
        ],
        {catalogId: 'https://example.com/union-isolation/v1'},
      );
      const s1 = bind(surface, 'm1').snapshot;
      assert.deepStrictEqual(s1['embedOrMediaList'], [GOOD]);
      assert.deepStrictEqual(s1['navOrTags'], ['tag-one', 'tag-two']);
      assert.deepStrictEqual(s1['inlineListArr'], [[GOOD]]);
      // As a string, embedOrMediaList uses the embed context (cdn.example.com is not in embed list).
      assert.strictEqual(bind(surface, 'm2').snapshot['embedOrMediaList'], undefined);
      processor.dispose();
    });

    it('rejects marks on typeless component/theme roots and on $defs.anyComponent', () => {
      assert.throws(
        () =>
          Catalog.fromJson(
            {
              catalogId: 'https://example.com/typeless-root/v1',
              protocolVersion: '1.0',
              components: {
                Bad: {
                  'x-a2ui-url-context': 'media',
                  properties: {url: {type: 'string'}},
                },
              },
            },
            '1.0',
          ),
        A2uiCatalogError,
      );
      assert.throws(
        () =>
          Catalog.fromJson(
            {
              catalogId: 'https://example.com/bad-any-comp/v1',
              protocolVersion: '1.0',
              $defs: {
                anyComponent: {
                  'x-a2ui-url-context': 'invalid',
                  oneOf: [{$ref: '#/components/Ok'}],
                },
                anyFunction: {oneOf: []},
              },
              components: {
                Ok: {
                  type: 'object',
                  properties: {url: {type: 'string', 'x-a2ui-url-context': 'media'}},
                },
              },
            },
            '1.0',
          ),
        A2uiCatalogError,
      );
      // Draft-07 `definitions.anyComponent` referencing a marked component must load cleanly.
      const draft7 = Catalog.fromJson(
        {
          catalogId: 'https://example.com/draft7-any-comp/v1',
          protocolVersion: '1.0',
          definitions: {
            anyComponent: {oneOf: [{$ref: '#/components/Ok'}]},
            anyFunction: {oneOf: []},
          },
          components: {
            Ok: {
              type: 'object',
              properties: {url: {type: 'string', 'x-a2ui-url-context': 'media'}},
            },
          },
        },
        '1.0',
      );
      assert.ok(draft7.components.has('Ok'));
    });

    it('enforces nested arrays/objects inside array-of-unions, preserves recursive allOf and optional defaults, and keeps array prop types', () => {
      // Compile-time assertions for ResolveA2uiProp array items.
      type AssertEqual<A, B> =
        (<T>() => T extends A ? 1 : 2) extends <T>() => T extends B ? 1 : 2 ? true : false;
      const _arrMedia: AssertEqual<
        ResolveA2uiProp<z.infer<ReturnType<typeof z.array<ReturnType<typeof mediaUrl>>>>>,
        string[]
      > = true;
      const _nullableMediaArr = z.array(mediaUrl().nullable());
      const _arrNullableMedia: AssertEqual<
        ResolveA2uiProp<z.infer<typeof _nullableMediaArr>>,
        Array<string | null>
      > = true;
      const _refinedListSchema = mediaUrl({base: DynamicStringListSchema.refine(() => true)});
      const _refinedList: AssertEqual<
        ResolveA2uiProp<z.infer<typeof _refinedListSchema>>,
        string[]
      > = true;
      const _mixedArrSchema = mediaUrl({base: z.array(z.union([z.string(), z.null()]))});
      const _mixedArr: AssertEqual<
        ResolveA2uiProp<z.infer<typeof _mixedArrSchema>>,
        Array<string | null>
      > = true;
      assert.ok(_arrMedia && _arrNullableMedia && _refinedList && _mixedArr);

      // 1. Array of union(mediaUrl, array<{u: embedUrl}>) and array of oneOf([DynamicString(media), array<embed>]).
      const api = {
        name: 'UnionArray',
        schema: z.object({
          items: z.array(z.union([mediaUrl(), z.array(z.object({u: embedUrl()}))])),
          embeds: z.array(z.union([mediaUrl(), z.array(embedUrl({base: z.string()}))])),
          navOrTags: z.union([mediaUrl({base: DynamicStringSchema}), z.array(z.string())]),
        }),
      } satisfies ComponentApi;
      const codeCatalog = new Catalog('https://example.com/union-arr/v1', '1.0', [api]);
      const p1 = new MessageProcessor<ComponentApi>([codeCatalog], undefined, {
        urlSecurityPolicy: new AllowlistUrlSecurityPolicy({
          media: ['cdn.example.com'],
          embed: ['embed.example.com'],
        }),
      });
      const {surface: s1} = createSurface(
        p1,
        [
          {
            id: 'u1',
            component: 'UnionArray',
            items: [[{u: 'javascript:alert(1)'}, {u: 'https://embed.example.com/ok'}]],
            embeds: [[GOOD, 'https://embed.example.com/ok']],
            navOrTags: ['not-a-url'],
          },
        ],
        {catalogId: 'https://example.com/union-arr/v1'},
      );
      const snap1 = bind(s1, 'u1').snapshot;
      assert.deepStrictEqual(snap1['items'], [
        [{u: undefined}, {u: 'https://embed.example.com/ok'}],
      ]);
      assert.deepStrictEqual(snap1['embeds'], [['https://embed.example.com/ok']]);
      assert.deepStrictEqual(snap1['navOrTags'], ['not-a-url']);
      p1.dispose();

      // 2. Recursive ZodLazy + ZodDefault+optional redeclared in allOf.
      const jsonCatalog = Catalog.fromJson(
        {
          catalogId: 'https://example.com/recursive-allof/v1',
          protocolVersion: '1.0',
          $defs: {
            Node: {
              type: 'object',
              properties: {
                u: {type: 'string', 'x-a2ui-url-context': 'media'},
                next: {$ref: '#/$defs/Node'},
              },
            },
          },
          components: {
            Tree: {
              type: 'object',
              allOf: [
                {
                  properties: {
                    root: {
                      type: 'object',
                      allOf: [
                        {$ref: '#/$defs/Node'},
                        {
                          properties: {
                            next: {type: 'object', properties: {tag: {type: 'string'}}},
                          },
                        },
                      ],
                    },
                    cfg: {
                      type: 'object',
                      default: {u: GOOD},
                      properties: {u: {type: 'string', 'x-a2ui-url-context': 'media'}},
                    },
                  },
                },
                {
                  properties: {
                    cfg: {type: 'object', properties: {label: {type: 'string'}}},
                  },
                },
              ],
            },
          },
        },
        '1.0',
      );
      const treeApi = jsonCatalog.components.get('Tree')!;
      // Omitting `cfg` must still pass schema validation (default preserved).
      assert.ok(treeApi.schema.safeParse({root: {u: GOOD}}).success);
      const p2 = new MessageProcessor<ComponentApi>([jsonCatalog], undefined, {
        urlSecurityPolicy: new AllowlistUrlSecurityPolicy({media: ['cdn.example.com']}),
      });
      const {surface: s2} = createSurface(
        p2,
        [{id: 't1', component: 'Tree', root: {u: GOOD, next: {u: BAD, tag: 'x'}}}],
        {catalogId: 'https://example.com/recursive-allof/v1'},
      );
      assert.deepStrictEqual(bind(s2, 't1').snapshot['root'], {
        u: GOOD,
        next: {u: undefined, tag: 'x'},
      });
      p2.dispose();
    });

    it('preserves URL marks through ZodLazy unions, transform.pipe, sibling oneOf+anyOf, and allOf defaults/required', () => {
      // 1. ZodLazy wrapping mediaUrl() and ZodPipeline variants (including transform.pipe).
      const codeApi = {
        name: 'LazyAndPipe',
        schema: z.object({
          lazyUrl: z.lazy(() => mediaUrl()),
          lazyPipedUrl: z.lazy(() => mediaUrl().pipe(z.any())),
          pipedUrl: z
            .string()
            .transform(x => x)
            .pipe(mediaUrl({base: z.string()})),
          mediaPipedAny: mediaUrl().pipe(z.any()),
          mediaTransformPipeEmbed: mediaUrl()
            .transform(v => v)
            .pipe(embedUrl()),
          unionTransformPipe: z
            .union([mediaUrl(), z.object({a: z.string()})])
            .transform(v => v)
            .pipe(z.union([z.string(), z.object({a: embedUrl({base: z.string()})})])),
          containerUnionPipe: z
            .union([
              z.object({a: mediaUrl({base: z.string()})}),
              z.array(mediaUrl({base: z.string()})),
            ])
            .transform(v => v)
            .pipe(
              z.union([
                z.object({a: embedUrl({base: z.string()})}),
                z.array(embedUrl({base: z.string()})),
              ]),
            ),
          objPipeUnion: z
            .object({a: z.string()})
            .pipe(z.union([z.string(), z.object({a: embedUrl({base: z.string()})})])),
          allOfAnyOf: z.intersection(
            z.union([z.string(), z.object({a: mediaUrl({base: z.string()})})]),
            z.union([
              z.string(),
              z.object({a: embedUrl({base: z.string()})}),
              z.array(embedUrl({base: z.string()})),
            ]),
          ),
        }),
      } satisfies ComponentApi;
      const codeCatalog = new Catalog('https://example.com/lazy-pipe/v1', '1.0', [codeApi]);
      const p1 = new MessageProcessor<ComponentApi>([codeCatalog], undefined, {
        urlSecurityPolicy: new AllowlistUrlSecurityPolicy({
          media: ['cdn.example.com'],
          embed: ['embed.example.com'],
        }),
      });
      const {surface: s1} = createSurface(
        p1,
        [
          {
            id: 'lp',
            component: 'LazyAndPipe',
            lazyUrl: BAD,
            lazyPipedUrl: BAD,
            pipedUrl: BAD,
            mediaPipedAny: BAD,
            mediaTransformPipeEmbed: GOOD,
            unionTransformPipe: {a: BAD},
            containerUnionPipe: {a: GOOD},
            objPipeUnion: {a: BAD},
            allOfAnyOf: {a: BAD},
          },
        ],
        {catalogId: 'https://example.com/lazy-pipe/v1'},
      );
      const lpSnap = bind(s1, 'lp').snapshot;
      assert.strictEqual(lpSnap['lazyUrl'], undefined);
      assert.strictEqual(lpSnap['lazyPipedUrl'], undefined);
      assert.strictEqual(lpSnap['pipedUrl'], undefined);
      assert.strictEqual(lpSnap['mediaPipedAny'], undefined);
      // embed context from pipe output outranks media context from pipe input.
      assert.strictEqual(lpSnap['mediaTransformPipeEmbed'], undefined);
      assert.deepStrictEqual(lpSnap['unionTransformPipe'], {a: undefined});
      assert.deepStrictEqual(lpSnap['containerUnionPipe'], {a: undefined});
      assert.deepStrictEqual(lpSnap['objPipeUnion'], {a: undefined});
      assert.deepStrictEqual(lpSnap['allOfAnyOf'], {a: undefined});
      p1.dispose();

      // 2. Sibling oneOf + anyOf, marked primitive default in allOf, and required nested allOf field.
      const jsonCatalog = Catalog.fromJson(
        {
          catalogId: 'https://example.com/oneof-anyof-allof/v1',
          protocolVersion: '1.0',
          components: {
            Combo: {
              type: 'object',
              allOf: [
                {
                  properties: {
                    both: {
                      oneOf: [{type: 'string'}, {type: 'number'}],
                      anyOf: [{type: 'string', 'x-a2ui-url-context': 'media'}, {type: 'number'}],
                    },
                    defPrim: {
                      type: 'string',
                      'x-a2ui-url-context': 'media',
                      default: GOOD,
                    },
                    nested: {
                      type: 'object',
                      properties: {
                        v: {
                          type: 'object',
                          default: {x: GOOD},
                          properties: {x: {type: 'string', 'x-a2ui-url-context': 'media'}},
                        },
                      },
                    },
                  },
                },
                {
                  properties: {
                    defPrim: {type: 'string'},
                    nested: {
                      type: 'object',
                      required: ['v'],
                      properties: {
                        v: {
                          type: 'object',
                          properties: {x: {type: 'string'}},
                        },
                      },
                    },
                  },
                },
              ],
            },
          },
        },
        '1.0',
      );
      const comboApi = jsonCatalog.components.get('Combo')!;
      const parsedDefault = comboApi.schema.safeParse({});
      assert.ok(parsedDefault.success);
      assert.strictEqual((parsedDefault.data as Record<string, unknown>)['defPrim'], GOOD);
      assert.strictEqual(comboApi.schema.safeParse({nested: {}}).success, false);

      const p2 = new MessageProcessor<ComponentApi>([jsonCatalog], undefined, {
        urlSecurityPolicy: new AllowlistUrlSecurityPolicy({media: ['cdn.example.com']}),
      });
      const {surface: s2} = createSurface(p2, [{id: 'c1', component: 'Combo', both: BAD}], {
        catalogId: 'https://example.com/oneof-anyof-allof/v1',
      });
      assert.strictEqual(bind(s2, 'c1').snapshot['both'], undefined);
      p2.dispose();
    });
  });
});
